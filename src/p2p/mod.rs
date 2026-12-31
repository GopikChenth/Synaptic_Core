//! P2P QUIC Transport, Peer Discovery, and Block Exchange Protocol.
//!
//! Handles:
//! - Ed25519 node identities and public key fingerprinting
//! - Local UDP peer discovery broadcasting
//! - High-performance QUIC multiplexed streams via Quinn
//! - Content-addressed block exchange and file revision replication

pub mod crypto;
mod folder_offers;
pub mod identity;
mod local_relay;
pub mod nat;
pub mod pairing;
pub mod relay;
mod revision_history;
pub mod swarm;
pub mod throttle;

pub use crypto::{CryptoError, EncryptedChunkEnvelope, EncryptionAlgorithm};
pub use swarm::{ChunkAssignment, FilePullItem, PullOrder, SchedulingStrategy, SwarmScheduler};
pub use throttle::{BandwidthLimiter, RateLimiter};

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use quinn::{ClientConfig, Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use tokio::sync::{broadcast, Mutex};
use tracing::{info, warn};

use crate::chunker::Chunker;
use crate::conflict::CoreEvent;
use crate::dag::RevisionNode;
use crate::engine::SyncEngine;
pub use crate::p2p::identity::{NodeIdentity, TlsIdentity};
use crate::state::runtime::PeerPresence;
use crate::storage::{
    FileRecord, IntroducedDevice, IntroducerPropagationResult, PendingDeviceRecord, RevisionRecord,
};

pub const DEFAULT_P2P_PORT: u16 = 9190;
pub const DEFAULT_DISCOVERY_PORT: u16 = 21027;

/// P2P wire message exchanged over QUIC streams.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum P2PMessage {
    Hello {
        device_id: String,
        device_name: String,
        folders: Vec<String>,
        #[serde(default)]
        cluster_devices: Vec<IntroducedDevice>,
        #[serde(default)]
        cert_pin: Option<String>,
    },
    RelayHello {
        device_id: String,
        signature: String,
    },
    RelayHelloAck,
    FolderShares(crate::storage::FolderSnapshot),
    FolderSharesAck,
    DeletionNotice {
        folder_id: String,
        relative_path: String,
        revision: RevisionNode,
        ancestors: Vec<RevisionRecord>,
    },
    RestoreAck {
        revision_hash: String,
    },
    DeletionAck {
        revision_hash: String,
    },
    IndexRequest {
        folder_id: String,
    },
    IndexResponse {
        folder_id: String,
        files: Vec<FileRecord>,
        revisions: Vec<RevisionRecord>,
        #[serde(default)]
        chunk_lists: HashMap<String, Vec<String>>,
    },
    ChunkRequest {
        chunk_hash: String,
    },
    ChunkResponse {
        chunk_hash: String,
        data: Vec<u8>,
    },
    FileNotice {
        #[serde(default)]
        confirm_restore: bool,
        folder_id: String,
        relative_path: String,
        revision: RevisionNode,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        ancestors: Vec<RevisionRecord>,
        chunk_hashes: Vec<String>,
        #[serde(default)]
        is_deleted: bool,
    },
    /// Cluster device announcement sent by an introducer node
    ClusterDevicesAnnouncement {
        introducer_id: String,
        devices: Vec<IntroducedDevice>,
        #[serde(default)]
        auto_trust: bool,
    },
    /// Request an encrypted chunk envelope from an untrusted storage node
    EncryptedChunkRequest {
        chunk_hash: String,
    },
    /// Encrypted chunk envelope exchanged with an untrusted storage node
    EncryptedChunkResponse {
        chunk_hash: String,
        envelope: EncryptedChunkEnvelope,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub device_name: String,
    pub p2p_port: u16,
    pub folders: Vec<String>,
    #[serde(default)]
    pub introduced_devices: Vec<IntroducedDevice>,
    #[serde(default)]
    pub cert_pin: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PeerInfo {
    pub device_id: String,
    pub device_name: String,
    pub addr: SocketAddr,
    pub last_seen: std::time::Instant,
}

impl PeerInfo {
    /// Probe a quiet LAN peer before presence expires. Never extend presence on send.
    fn probe_target(&self, discovery_port: u16, ttl: Duration) -> Option<SocketAddr> {
        let age = self.last_seen.elapsed();
        let SocketAddr::V4(addr) = self.addr else {
            return None;
        };
        if !addr.ip().is_private() || age < ttl / 3 || age >= ttl * 2 {
            return None;
        }
        Some(SocketAddr::new(self.addr.ip(), discovery_port))
    }
}

#[cfg(test)]
#[test]
fn probes_only_quiet_recent_lan_peers_on_the_discovery_port() {
    let mut peer = PeerInfo {
        device_id: "a".repeat(64),
        device_name: "mobile".into(),
        addr: "192.168.1.4:9190".parse().unwrap(),
        last_seen: std::time::Instant::now(),
    };
    let ttl = Duration::from_secs(30);
    assert_eq!(peer.probe_target(21027, ttl), None);
    peer.last_seen -= Duration::from_secs(12);
    assert_eq!(
        peer.probe_target(21027, ttl),
        Some("192.168.1.4:21027".parse().unwrap())
    );
    peer.addr = "203.0.113.1:9190".parse().unwrap();
    assert_eq!(peer.probe_target(21027, ttl), None);
    peer.addr = "192.168.1.4:9190".parse().unwrap();
    peer.last_seen -= ttl * 2;
    assert_eq!(peer.probe_target(21027, ttl), None);
}

type Sessions = Arc<std::sync::Mutex<HashMap<usize, (String, quinn::Connection)>>>;

struct SessionGuard(Sessions, usize);
impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.lock().unwrap().remove(&self.1);
    }
}

#[derive(Clone)]
pub struct P2PManager {
    sessions: Sessions,
    identity: NodeIdentity,
    tls_identity: TlsIdentity,
    device_name: String,
    p2p_port: u16,
    sync_engine: SyncEngine,
    peers: Arc<Mutex<HashMap<String, PeerInfo>>>,
    peer_count: Arc<AtomicUsize>,
    event_sender: broadcast::Sender<CoreEvent>,
    discovery_port: Arc<AtomicU16>,
    pairings: Arc<Mutex<pairing::Pairings>>,
    pub(crate) watchers: Arc<std::sync::Mutex<HashMap<String, notify::RecommendedWatcher>>>,
    relay_endpoint: Arc<Mutex<Option<Endpoint>>>,
    relay_peers: Arc<Mutex<HashMap<String, (SocketAddr, std::time::Instant)>>>,
}

fn discovery_reply_target(
    source: SocketAddr,
    port: u16,
    id: &str,
    recent: &mut HashMap<std::net::Ipv4Addr, std::time::Instant>,
) -> Option<SocketAddr> {
    let SocketAddr::V4(address) = source else {
        return None;
    };
    // Broadcasts originate on ephemeral ports. Replies originate on the listener
    // port and must never generate another reply.
    let ip = *address.ip();
    if source.port() == port
        || !ip.is_private()
        || id.len() != 64
        || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    recent.retain(|_, sent| sent.elapsed() < Duration::from_secs(4));
    if recent.len() >= 128 || recent.contains_key(&ip) {
        return None;
    }
    recent.insert(ip, std::time::Instant::now());
    Some(SocketAddr::new(ip.into(), port))
}

#[cfg(test)]
#[test]
fn lan_beacon_replies_are_bounded_and_never_echo() {
    let id = "ab".repeat(32);
    let mut recent = HashMap::new();
    let mut target =
        |addr: &str| discovery_reply_target(addr.parse().unwrap(), 21027, &id, &mut recent);
    assert_eq!(target("192.168.1.2:21027"), None);
    assert_eq!(target("203.0.113.2:41000"), None);
    assert_eq!(
        target("192.168.1.2:41000"),
        Some("192.168.1.2:21027".parse().unwrap())
    );
    assert_eq!(target("192.168.1.2:41001"), None);
}

fn bind_discovery_socket(port: u16) -> Result<UdpSocket, Box<dyn std::error::Error + Send + Sync>> {
    use socket2::{Domain, Protocol, Socket, Type};
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    let _ = socket.set_reuse_address(true);
    #[cfg(unix)]
    let _ = socket.set_reuse_port(true);
    let _ = socket.set_nonblocking(true);
    socket.bind(&addr.into())?;
    let std_sock: std::net::UdpSocket = socket.into();
    let tokio_sock = UdpSocket::from_std(std_sock)?;
    Ok(tokio_sock)
}

impl P2PManager {
    pub fn new(
        identity: NodeIdentity,
        tls_identity: TlsIdentity,
        device_name: String,
        p2p_port: u16,
        sync_engine: SyncEngine,
        peer_count: Arc<AtomicUsize>,
        event_sender: broadcast::Sender<CoreEvent>,
    ) -> Self {
        Self {
            identity,
            tls_identity,
            device_name,
            p2p_port,
            sync_engine,
            peers: Arc::new(Mutex::new(HashMap::new())),
            peer_count,
            event_sender,
            discovery_port: Arc::new(AtomicU16::new(0)),
            pairings: Arc::new(Mutex::new(pairing::Pairings::default())),
            watchers: Arc::default(),
            sessions: Arc::default(),
            relay_endpoint: Arc::default(),
            relay_peers: Arc::default(),
        }
    }

    pub fn device_id(&self) -> &str {
        &self.identity.device_id
    }

    pub fn tls_identity(&self) -> &TlsIdentity {
        &self.tls_identity
    }

    /// Records an unknown remote peer into pending pairing requests and broadcasts an event.
    pub fn stage_pending_peer(
        storage: &crate::storage::StorageEngine,
        event_sender: &broadcast::Sender<CoreEvent>,
        device_id: &str,
        device_name: &str,
        address: &str,
        cert_pin: Option<String>,
    ) {
        let is_new = storage
            .get_pending_device(device_id)
            .map(|p| p.is_none())
            .unwrap_or(true);

        let staged = storage
            .add_pending_device(&PendingDeviceRecord {
                device_id: device_id.to_string(),
                name: device_name.to_string(),
                address: address.to_string(),
                received_at: chrono::Utc::now().timestamp_millis(),
                cert_pin,
            })
            .unwrap_or(false);
        if !staged {
            // Previously rejected: stay silent instead of re-prompting the user.
            return;
        }

        if is_new {
            info!(
                "Incoming pairing request staged for {} ({}) at {}",
                device_name, device_id, address
            );
            let _ = event_sender.send(CoreEvent::DevicePending {
                device_id: device_id.to_string(),
                name: device_name.to_string(),
                address: address.to_string(),
            });
        }
    }

    /// Records a heartbeat from a peer: refreshes the routing table entry and marks it
    /// online in the presence state machine. Returns `true` when the peer just came
    /// online (first contact or back from offline), i.e. when `PEER_CONNECTED` is due.
    pub async fn update_peer_info(
        peers: &Arc<Mutex<HashMap<String, PeerInfo>>>,
        peer_count: &Arc<AtomicUsize>,
        presence: &PeerPresence,
        device_id: String,
        device_name: String,
        addr: SocketAddr,
    ) -> bool {
        let came_online = presence.heard_from(&device_id).is_some();
        let mut map = peers.lock().await;
        map.insert(
            device_id.clone(),
            PeerInfo {
                device_id,
                device_name,
                addr,
                last_seen: std::time::Instant::now(),
            },
        );
        peer_count.store(presence.online_count(), Ordering::Relaxed);
        came_online
    }

    async fn record_relay_contact(&self, id: &str, address: SocketAddr) {
        self.relay_peers
            .lock()
            .await
            .insert(id.to_owned(), (address, std::time::Instant::now()));
        let presence = self.sync_engine.peer_presence();
        if presence.heard_from(id).is_some() {
            self.peer_count
                .store(presence.online_count(), Ordering::Relaxed);
            let _ = self.event_sender.send(CoreEvent::PeerConnected {
                peer_id: id.to_owned(),
                addr: address.to_string(),
            });
        }
    }

    /// Periodically moves silent peers offline and emits `PEER_DISCONNECTED` for paired
    /// devices. The routing table is left intact so sync still reaches peers that are
    /// reachable but quiet (e.g. outside LAN discovery).
    pub fn start_presence_monitor(&self) -> tokio::task::JoinHandle<()> {
        let presence = self.sync_engine.peer_presence().clone();
        let peer_count = self.peer_count.clone();
        let event_sender = self.event_sender.clone();
        let storage = self.sync_engine.storage().clone();
        let period = (presence.ttl() / 6).max(Duration::from_secs(1));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let gone = presence.sweep();
                if gone.is_empty() {
                    continue;
                }
                peer_count.store(presence.online_count(), Ordering::Relaxed);
                for peer_id in gone {
                    if matches!(storage.get_device(&peer_id), Ok(Some(_))) {
                        info!(
                            "Peer {} went offline (no contact for {:?})",
                            peer_id,
                            presence.ttl()
                        );
                        let _ = event_sender.send(CoreEvent::PeerDisconnected { peer_id });
                    }
                }
            }
        })
    }

    /// Spawns UDP broadcast discovery listener and periodic announcer.
    pub fn start_discovery(&self, discovery_port: u16) -> [tokio::task::JoinHandle<()>; 3] {
        let device_id = self.identity.device_id.clone();
        let p2p_port = self.p2p_port;
        let peers = self.peers.clone();
        let peer_count = self.peer_count.clone();
        let event_sender = self.event_sender.clone();
        let storage_listener = self.sync_engine.storage().clone();
        let storage_announcer = self.sync_engine.storage().clone();
        let presence = self.sync_engine.peer_presence().clone();
        let pairing_listener = self.clone();
        // A multi-adapter host may receive a LAN broadcast but send its own via a
        // different interface. Return a minimal beacon on the incoming LAN so the
        // sender can learn our address for signed invitations and presence.
        let reply = serde_json::to_vec(&DiscoveredPeer {
            device_id: device_id.clone(),
            device_name: self.device_name.clone(),
            p2p_port,
            folders: Vec::new(),
            introduced_devices: Vec::new(),
            cert_pin: None,
        })
        .expect("discovery beacon is serializable");
        let probe = reply.clone();

        let listener = tokio::spawn(async move {
            let socket = match bind_discovery_socket(discovery_port) {
                Ok(s) => s,
                Err(e) => {
                    warn!(
                        "Failed to bind UDP discovery listener on port {}: {}",
                        discovery_port, e
                    );
                    return;
                }
            };

            pairing_listener
                .discovery_port
                .store(discovery_port, Ordering::Relaxed);
            let mut buf = [0u8; 4096];
            let mut replies = HashMap::new();
            loop {
                if let Ok((len, src_addr)) = socket.recv_from(&mut buf).await {
                    if let Ok(packet) =
                        serde_json::from_slice::<pairing::SignedMessage>(&buf[..len])
                    {
                        if let Err(error) = pairing_listener
                            .handle_pairing_message(packet, Some(src_addr.ip()))
                            .await
                        {
                            warn!("Could not apply pairing message: {error}");
                        }
                        continue;
                    }
                    if let Ok(peer) = serde_json::from_slice::<DiscoveredPeer>(&buf[..len]) {
                        if peer.device_id != device_id {
                            let mut peer_addr = src_addr;
                            peer_addr.set_port(peer.p2p_port);

                            let trusted = match storage_listener.get_device(&peer.device_id) {
                                Ok(Some(dev)) if dev.is_trusted && !dev.is_paused => true,
                                Ok(Some(_)) => continue,
                                Ok(None) => false,
                                Err(_) => continue,
                            };
                            if let Some(target) = discovery_reply_target(
                                src_addr,
                                discovery_port,
                                &peer.device_id,
                                &mut replies,
                            ) {
                                let _ = socket.send_to(&reply, target).await;
                            }
                            if !trusted {
                                pairing_listener
                                    .remember_discovered_address(&peer.device_id, src_addr.ip())
                                    .await;
                                continue;
                            }

                            let is_new = Self::update_peer_info(
                                &peers,
                                &peer_count,
                                &presence,
                                peer.device_id.clone(),
                                peer.device_name.clone(),
                                peer_addr,
                            )
                            .await;

                            if is_new {
                                info!(
                                    "Discovered paired peer {} ({}) at {}",
                                    peer.device_name, peer.device_id, peer_addr
                                );
                                let _ = event_sender.send(CoreEvent::PeerConnected {
                                    peer_id: peer.device_id,
                                    addr: peer_addr.to_string(),
                                });
                            }
                        }
                    }
                }
            }
        });

        // 2. Periodic discovery broadcast task
        let dev_id = self.identity.device_id.clone();
        let dev_name = self.device_name.clone();
        let cert_pin = self.tls_identity.certificate_pin();
        let pairing_announcer = self.clone();
        let announcer = tokio::spawn(async move {
            let bind_addr = SocketAddr::from(([0, 0, 0, 0], 0));
            let socket = match UdpSocket::bind(bind_addr).await {
                Ok(s) => s,
                Err(e) => {
                    warn!("Failed to bind UDP broadcast sender: {}", e);
                    return;
                }
            };
            let _ = socket.set_broadcast(true);
            let target_addr = SocketAddr::from(([255, 255, 255, 255], discovery_port));

            loop {
                let folders = storage_announcer
                    .list_folders()
                    .map(|list| list.into_iter().map(|f| f.folder_id).collect())
                    .unwrap_or_default();

                let introduced_devices = if storage_announcer
                    .is_device_introducer(&dev_id)
                    .unwrap_or(false)
                {
                    storage_announcer
                        .list_devices()
                        .map(|list| {
                            list.into_iter()
                                .map(|d| IntroducedDevice {
                                    device_id: d.device_id,
                                    name: d.name,
                                    addresses: d.addresses,
                                    is_trusted: d.is_trusted,
                                    cert_name: d.cert_name,
                                })
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };

                let announcement = DiscoveredPeer {
                    device_id: dev_id.clone(),
                    device_name: dev_name.clone(),
                    p2p_port,
                    folders,
                    introduced_devices,
                    cert_pin: Some(cert_pin.clone()),
                };

                if let Ok(payload) = serde_json::to_vec(&announcement) {
                    let _ = socket.send_to(&payload, target_addr).await;
                }
                // Wi-Fi may filter broadcasts while unicast still works. Use the
                // ephemeral sender so the peer's listener returns a direct beacon.
                let ttl = pairing_announcer.sync_engine.peer_presence().ttl();
                let probes = pairing_announcer
                    .peers
                    .lock()
                    .await
                    .values()
                    .filter_map(|peer| {
                        let target = peer.probe_target(discovery_port, ttl)?;
                        Some((peer.device_id.clone(), target))
                    })
                    .collect::<Vec<_>>();
                for (id, target) in probes {
                    if matches!(storage_announcer.get_device(&id), Ok(Some(dev)) if dev.is_trusted && !dev.is_paused)
                    {
                        let _ = socket.send_to(&probe, target).await;
                    }
                }
                pairing_announcer
                    .send_pairing_requests(&socket, target_addr)
                    .await;

                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        // 3. Continuous FileNotice replication listener
        let replication_manager = self.clone();
        let mut file_event_rx = self.event_sender.subscribe();
        let replication = tokio::spawn(async move {
            loop {
                let event = match file_event_rx.recv().await {
                    Ok(event) => event,
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if let CoreEvent::PeerConnected { peer_id, .. } = event {
                    replication_manager.catch_up_peer(peer_id);
                    continue;
                }
                if let CoreEvent::FileChanged {
                    folder_id,
                    relative_path,
                    revision,
                } = event
                {
                    let _ = replication_manager
                        .broadcast_file_notice(&folder_id, &relative_path, &revision)
                        .await;
                }
            }
        });
        [listener, announcer, replication]
    }

    /// Processes introduced device announcements from a peer.
    /// If the peer is marked as an introducer in SQLite (introducer = 1),
    /// the announced devices are automatically propagated to pending or trusted devices.
    pub fn handle_cluster_announcement(
        &self,
        introducer_id: &str,
        devices: &[IntroducedDevice],
        auto_trust: bool,
    ) -> Result<IntroducerPropagationResult, Box<dyn std::error::Error + Send + Sync>> {
        let storage = self.sync_engine.storage();
        let report = storage.propagate_introducer_devices(introducer_id, devices, auto_trust)?;

        for trusted_id in &report.added_trusted {
            if let Ok(Some(dev)) = storage.get_device(trusted_id) {
                let _ = self.event_sender.send(CoreEvent::DevicePaired {
                    device_id: dev.device_id,
                    name: dev.name,
                });
            }
        }

        Ok(report)
    }

    /// Handles incoming P2P messages over QUIC or tests.
    pub async fn handle_p2p_message(
        &self,
        msg: P2PMessage,
        peer_addr: Option<SocketAddr>,
    ) -> Result<Option<P2PMessage>, Box<dyn std::error::Error + Send + Sync>> {
        match msg {
            P2PMessage::ClusterDevicesAnnouncement {
                introducer_id,
                devices,
                auto_trust,
            } => {
                let report =
                    self.handle_cluster_announcement(&introducer_id, &devices, auto_trust)?;
                info!(
                    "Introducer {} announced {} cluster devices: added {} trusted, {} pending",
                    introducer_id,
                    devices.len(),
                    report.added_trusted.len(),
                    report.added_pending.len(),
                );
                Ok(None)
            }
            P2PMessage::Hello {
                device_id,
                device_name,
                folders: _,
                cluster_devices: _,
                cert_pin: _,
            } => {
                let storage = self.sync_engine.storage();
                let is_paired = storage
                    .get_device(&device_id)?
                    .is_some_and(|device| device.is_trusted && !device.is_paused);
                if !is_paired {
                    return Ok(None);
                }

                if let Some(addr) = peer_addr {
                    let is_new = Self::update_peer_info(
                        &self.peers,
                        &self.peer_count,
                        self.sync_engine.peer_presence(),
                        device_id.clone(),
                        device_name.clone(),
                        addr,
                    )
                    .await;

                    if is_new {
                        let _ = self.event_sender.send(CoreEvent::PeerConnected {
                            peer_id: device_id,
                            addr: addr.to_string(),
                        });
                    }
                }
                Ok(None)
            }
            P2PMessage::RelayHello { .. }
            | P2PMessage::RelayHelloAck
            | P2PMessage::FolderShares(_)
            | P2PMessage::FolderSharesAck
            | P2PMessage::DeletionNotice { .. }
            | P2PMessage::RestoreAck { .. }
            | P2PMessage::DeletionAck { .. } => Ok(None),
            P2PMessage::ChunkRequest { chunk_hash } => {
                if let Some(data) = self.sync_engine.storage().get_chunk(&chunk_hash)? {
                    Ok(Some(P2PMessage::ChunkResponse { chunk_hash, data }))
                } else {
                    Ok(None)
                }
            }
            P2PMessage::ChunkResponse { chunk_hash, data } => {
                if Chunker::hash_block(&data) != chunk_hash {
                    return Err("Rejected chunk with a mismatched content hash".into());
                }
                self.sync_engine.storage().put_chunk(&chunk_hash, &data)?;
                Ok(None)
            }
            P2PMessage::EncryptedChunkRequest { chunk_hash } => {
                if let Some(envelope) = self
                    .sync_engine
                    .storage()
                    .get_encrypted_chunk(&chunk_hash)?
                {
                    Ok(Some(P2PMessage::EncryptedChunkResponse {
                        chunk_hash,
                        envelope,
                    }))
                } else {
                    Ok(None)
                }
            }
            P2PMessage::EncryptedChunkResponse {
                chunk_hash,
                envelope,
            } => {
                if envelope.chunk_hash != chunk_hash {
                    return Err("Rejected encrypted chunk with a mismatched envelope hash".into());
                }
                self.sync_engine.storage().put_encrypted_chunk(&envelope)?;
                Ok(None)
            }
            P2PMessage::IndexRequest { folder_id } => {
                let files = self
                    .sync_engine
                    .storage()
                    .list_files_in_folder(&folder_id)?;
                let mut revisions = Vec::with_capacity(files.len());
                let mut chunk_lists = HashMap::new();
                for file in &files {
                    if let Some(revision) = self
                        .sync_engine
                        .storage()
                        .get_revision(&file.current_revision)?
                    {
                        if let Ok(chunks) = self
                            .sync_engine
                            .storage()
                            .get_revision_chunks(&revision.revision_hash)
                        {
                            chunk_lists.insert(revision.revision_hash.clone(), chunks);
                        }
                        revisions.push(revision);
                    }
                }
                let roots: Vec<String> = revisions
                    .iter()
                    .flat_map(|record| [&record.parent_1, &record.parent_2])
                    .filter_map(|parent| parent.clone())
                    .collect();
                let heads = revisions
                    .iter()
                    .map(|record| record.revision_hash.clone())
                    .collect::<std::collections::HashSet<_>>();
                revisions.extend(
                    self.revision_history(&roots)?
                        .into_iter()
                        .filter(|revision| !heads.contains(&revision.revision_hash)),
                );
                Ok(Some(P2PMessage::IndexResponse {
                    folder_id,
                    files,
                    revisions,
                    chunk_lists,
                }))
            }
            P2PMessage::IndexResponse {
                folder_id,
                files,
                revisions,
                chunk_lists,
            } => {
                let _ = self.event_sender.send(CoreEvent::RemoteIndexUpdated {
                    device_id: peer_addr
                        .map(|addr| addr.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    folder_id: folder_id.clone(),
                    file_count: files.len(),
                });
                let _ = self
                    .apply_remote_index(
                        &folder_id,
                        &files,
                        &revisions,
                        &chunk_lists,
                        None,
                        None,
                        peer_addr,
                    )
                    .await;
                Ok(None)
            }
            P2PMessage::FileNotice {
                folder_id,
                relative_path,
                revision,
                ancestors,
                chunk_hashes,
                is_deleted,
                ..
            } => {
                if let Ok(Some(_)) = self.sync_engine.storage().get_folder(&folder_id) {
                    if !is_deleted {
                        self.import_revision_history(&revision.parent_hashes, &ancestors)?;
                        let author_id = revision.author_device_id.clone();
                        let _ = self
                            .fetch_chunks_and_reconcile(
                                &folder_id,
                                &relative_path,
                                &revision,
                                &chunk_hashes,
                                None,
                                Some(&author_id),
                                peer_addr,
                            )
                            .await;
                    }
                }
                Ok(None)
            }
        }
    }

    /// Configures a QUIC server with a persistent certificate which paired
    /// devices can pin.  A restart must not silently change peer identity.
    pub fn create_quic_server(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<Endpoint, Box<dyn std::error::Error + Send + Sync>> {
        let endpoint = Endpoint::server(self.quic_server_config()?, bind_addr)?;
        Ok(endpoint)
    }

    fn quic_server_config(&self) -> Result<ServerConfig, crate::BoxError> {
        let cert_der = CertificateDer::from(self.tls_identity.certificate_der.clone());
        let priv_key = PrivatePkcs8KeyDer::from(self.tls_identity.private_key_der.clone());

        let mut server_config = ServerConfig::with_single_cert(vec![cert_der], priv_key.into())?;

        // Transport settings
        let transport = Arc::get_mut(&mut server_config.transport).unwrap();
        transport.max_idle_timeout(Some(Duration::from_secs(30).try_into()?));

        Ok(server_config)
    }

    fn track_connection(
        &self,
        peer: &str,
        conn: &quinn::Connection,
    ) -> Result<SessionGuard, crate::BoxError> {
        let id = conn.stable_id();
        self.sessions
            .lock()
            .unwrap()
            .insert(id, (peer.to_owned(), conn.clone()));
        let guard = SessionGuard(self.sessions.clone(), id);
        // Check after registration so a concurrent pause cannot miss a session.
        if !self
            .sync_engine
            .storage()
            .get_device(peer)?
            .is_some_and(|d| d.is_trusted && !d.is_paused)
        {
            conn.close(0u32.into(), b"device paused");
            return Err("Device unavailable".into());
        }
        Ok(guard)
    }

    pub(crate) fn disconnect_peer(&self, peer: &str) {
        for (id, conn) in self.sessions.lock().unwrap().values() {
            if id == peer {
                conn.close(0u32.into(), b"device paused");
            }
        }
    }

    fn check_transfer(&self, folder: &str, peer: Option<&str>) -> Result<(), crate::BoxError> {
        let db = self.sync_engine.storage();
        if !db.get_folder(folder)?.is_some_and(|f| !f.is_paused) {
            return Err("Folder paused or removed".into());
        }
        if let Some(id) = peer {
            if db.get_device(id)?.is_some_and(|d| d.is_paused) {
                return Err("Device paused".into());
            }
        }
        Ok(())
    }

    fn client_config_for_device(
        &self,
        device_id: &str,
    ) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
        let device = self
            .sync_engine
            .storage()
            .get_device(device_id)?
            .ok_or("Unknown peer")?;
        if device.is_paused || !device.is_trusted {
            return Err("Peer is not trusted and active".into());
        }
        let pin = device
            .cert_name
            .ok_or("Peer has no pinned TLS certificate; pair it with its certificate pin")?;
        let certificate = hex::decode(pin)?;
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(certificate))?;
        Ok(ClientConfig::with_root_certificates(Arc::new(roots))?)
    }

    async fn send_on_connection(
        connection: &quinn::Connection,
        message: &P2PMessage,
    ) -> Result<Option<P2PMessage>, Box<dyn std::error::Error + Send + Sync>> {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&serde_json::to_vec(message)?).await?;
        send.finish()?;
        let response = recv.read_to_end(16 * 1024 * 1024).await?;
        if response.is_empty() {
            Ok(None)
        } else {
            Ok(Some(serde_json::from_slice(&response)?))
        }
    }

    /// Establishes an authenticated QUIC connection to a paired peer.
    pub async fn connect_to_peer(
        &self,
        device_id: &str,
        address: SocketAddr,
    ) -> Result<(Endpoint, quinn::Connection), Box<dyn std::error::Error + Send + Sync>> {
        self.connect_peer(device_id, address, local_relay::is_relayed(address))
            .await
    }

    async fn connect_peer(
        &self,
        device_id: &str,
        address: SocketAddr,
        signed: bool,
    ) -> Result<(Endpoint, quinn::Connection), crate::BoxError> {
        let client_config = self.client_config_for_device(device_id)?;
        let endpoint = if local_relay::is_relayed(address) {
            if local_relay::address_for(device_id) != Some(address) {
                return Err("Invalid local relay route".into());
            }
            self.relay_endpoint
                .lock()
                .await
                .clone()
                .ok_or("Local sync relay is offline")?
        } else {
            Endpoint::client(SocketAddr::from(([0, 0, 0, 0], 0)))?
        };
        let connection = endpoint
            .connect_with(client_config, address, "synapse.p2p")?
            .await?;
        if signed {
            let signature = self
                .identity
                .signing_key
                .sign(&relay_session_proof(&connection)?);
            let response = Self::send_on_connection(
                &connection,
                &P2PMessage::RelayHello {
                    device_id: self.identity.device_id.clone(),
                    signature: hex::encode(signature.to_bytes()),
                },
            )
            .await?;
            if !matches!(response, Some(P2PMessage::RelayHelloAck)) {
                connection.close(1u32.into(), b"relay identity not accepted");
                return Err("Remote device did not authorize the local relay connection".into());
            }
            return Ok((endpoint, connection));
        }
        let folders = self
            .sync_engine
            .storage()
            .list_folders()?
            .into_iter()
            .map(|folder| folder.folder_id)
            .collect();
        Self::send_on_connection(
            &connection,
            &P2PMessage::Hello {
                device_id: self.identity.device_id.clone(),
                device_name: self.device_name.clone(),
                folders,
                cluster_devices: Vec::new(),
                cert_pin: Some(self.tls_identity.certificate_pin()),
            },
        )
        .await?;
        Ok((endpoint, connection))
    }

    /// Sends an authenticated request to a paired peer over a certificate-pinned
    /// QUIC connection.  The Hello stream establishes the application session
    /// before any index or chunk operation is permitted.
    pub async fn request_peer(
        &self,
        device_id: &str,
        address: SocketAddr,
        message: P2PMessage,
    ) -> Result<Option<P2PMessage>, Box<dyn std::error::Error + Send + Sync>> {
        let (_endpoint, connection) = self.connect_to_peer(device_id, address).await?;
        self.request_on_connection(device_id, &connection, &message)
            .await
    }

    async fn request_on_connection(
        &self,
        peer: &str,
        connection: &quinn::Connection,
        message: &P2PMessage,
    ) -> Result<Option<P2PMessage>, crate::BoxError> {
        let _session = self.track_connection(peer, connection)?;
        let response = match message {
            P2PMessage::FileNotice {
                folder_id,
                chunk_hashes,
                ..
            } => {
                self.check_transfer(folder_id, Some(peer))?;
                tokio::select! {
                    response = Self::send_on_connection(connection, message) => response,
                    result = self.serve_notice_chunks(connection, folder_id, peer, chunk_hashes) => {
                        result?;
                        Ok(None)
                    }
                }
            }
            _ => Self::send_on_connection(connection, message).await,
        };
        connection.close(0u32.into(), b"request complete");
        response
    }

    async fn serve_notice_chunks(
        &self,
        connection: &quinn::Connection,
        folder: &str,
        peer: &str,
        offered: &[String],
    ) -> Result<(), crate::BoxError> {
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let bytes = recv.read_to_end(4096).await?;
            if let Ok(P2PMessage::ChunkRequest { chunk_hash }) = serde_json::from_slice(&bytes) {
                self.check_transfer(folder, Some(peer))?;
                if offered.contains(&chunk_hash) {
                    if let Some(data) = self.sync_engine.storage().get_chunk(&chunk_hash)? {
                        send.write_all(&serde_json::to_vec(&P2PMessage::ChunkResponse {
                            chunk_hash,
                            data,
                        })?)
                        .await?;
                    }
                }
            }
            send.finish()?;
        }
        Ok(())
    }

    async fn fetch_chunk_on_connection(
        connection: &quinn::Connection,
        chunk_hash: &str,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
        let req = P2PMessage::ChunkRequest {
            chunk_hash: chunk_hash.to_string(),
        };
        let resp = Self::send_on_connection(connection, &req).await?;
        match resp {
            Some(P2PMessage::ChunkResponse {
                chunk_hash: resp_hash,
                data,
            }) => {
                if resp_hash != chunk_hash {
                    return Err(format!(
                        "Chunk hash mismatch: expected {}, got {}",
                        chunk_hash, resp_hash
                    )
                    .into());
                }
                if Chunker::hash_block(&data) != chunk_hash {
                    return Err(format!(
                        "Corrupt chunk content: hash does not match {}",
                        chunk_hash
                    )
                    .into());
                }
                Ok(data)
            }
            _ => Err(format!("Failed to retrieve chunk {}", chunk_hash).into()),
        }
    }

    /// Fetches any missing chunks in `chunk_hashes` from the active QUIC connection
    /// (or connects via `request_peer`), verifies their BLAKE3 content hash, saves them
    /// to CAS, and applies the remote revision to the filesystem and DAG.
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_chunks_and_reconcile(
        &self,
        folder_id: &str,
        relative_path: &str,
        revision: &RevisionNode,
        chunk_hashes: &[String],
        connection: Option<&quinn::Connection>,
        peer_device_id: Option<&str>,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        for chunk_hash in chunk_hashes {
            self.check_transfer(folder_id, peer_device_id)?;
            if self.sync_engine.storage().get_chunk(chunk_hash)?.is_none() {
                let data = if let Some(conn) = connection {
                    Self::fetch_chunk_on_connection(conn, chunk_hash).await?
                } else if let (Some(dev_id), Some(addr)) = (peer_device_id, peer_addr) {
                    let req = P2PMessage::ChunkRequest {
                        chunk_hash: chunk_hash.clone(),
                    };
                    match self.request_peer(dev_id, addr, req).await? {
                        Some(P2PMessage::ChunkResponse { data, .. }) => {
                            if Chunker::hash_block(&data) != *chunk_hash {
                                return Err(
                                    format!("Corrupt chunk content for {}", chunk_hash).into()
                                );
                            }
                            data
                        }
                        _ => {
                            return Err(format!(
                                "Could not fetch chunk {} from peer {}",
                                chunk_hash, dev_id
                            )
                            .into())
                        }
                    }
                } else {
                    return Err(format!(
                        "Missing chunk {} and no peer connection available",
                        chunk_hash
                    )
                    .into());
                };
                self.sync_engine.storage().put_chunk(chunk_hash, &data)?;
            }
        }

        let payload = self
            .sync_engine
            .storage()
            .read_chunks_payload(chunk_hashes)?;
        self.check_transfer(folder_id, peer_device_id)?;
        self.sync_engine.reconcile_remote_revision(
            folder_id,
            relative_path,
            revision,
            chunk_hashes,
            &payload,
        )?;
        Ok(())
    }

    /// Reconciles all remote files and tombstones received from an IndexResponse.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_remote_index(
        &self,
        folder_id: &str,
        files: &[FileRecord],
        revisions: &[RevisionRecord],
        chunk_lists: &HashMap<String, Vec<String>>,
        connection: Option<&quinn::Connection>,
        peer_device_id: Option<&str>,
        peer_addr: Option<SocketAddr>,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let rev_map: HashMap<&str, &RevisionRecord> = revisions
            .iter()
            .map(|r| (r.revision_hash.as_str(), r))
            .collect();

        for file in files {
            self.check_transfer(folder_id, peer_device_id)?;
            let local_file = self
                .sync_engine
                .storage()
                .get_file(folder_id, &file.relative_path)?;

            if file.is_deleted {
                if peer_device_id.is_some() {
                    if let Some(record) = rev_map.get(file.current_revision.as_str()) {
                        let revision = if record.manifest_hash == crate::dag::DELETION_MANIFEST {
                            RevisionNode::from_record(record)
                        } else {
                            crate::engine::deletions::legacy_deletion(file.current_revision.clone())
                        };
                        self.import_revision_history(&revision.parent_hashes, revisions)?;
                        self.sync_engine.reconcile_deletion(
                            folder_id,
                            &file.relative_path,
                            &revision,
                        )?;
                    }
                }
                continue;
            }

            let needs_sync = match &local_file {
                Some(lf) => lf.current_revision != file.current_revision || lf.is_deleted,
                None => true,
            };

            if needs_sync {
                if let Some(rev_rec) = rev_map.get(file.current_revision.as_str()) {
                    let mut parent_hashes = Vec::new();
                    if let Some(p1) = &rev_rec.parent_1 {
                        parent_hashes.push(p1.clone());
                    }
                    if let Some(p2) = &rev_rec.parent_2 {
                        parent_hashes.push(p2.clone());
                    }

                    let rev_node = RevisionNode {
                        revision_hash: rev_rec.revision_hash.clone(),
                        parent_hashes,
                        manifest_hash: rev_rec.manifest_hash.clone(),
                        author_device_id: rev_rec.author_device.clone(),
                        sequence_number: rev_rec.sequence_number,
                        file_size: rev_rec.file_size,
                        mtime_nanos: rev_rec.created_at,
                    };

                    self.import_revision_history(&rev_node.parent_hashes, revisions)?;
                    let empty_chunks = Vec::new();
                    let chunk_hashes = chunk_lists
                        .get(&rev_rec.revision_hash)
                        .unwrap_or(&empty_chunks);

                    if let Err(e) = self
                        .fetch_chunks_and_reconcile(
                            folder_id,
                            &file.relative_path,
                            &rev_node,
                            chunk_hashes,
                            connection,
                            peer_device_id,
                            peer_addr,
                        )
                        .await
                    {
                        warn!(
                            "Failed to reconcile remote file {}/{}: {}",
                            folder_id, file.relative_path, e
                        );
                        return Err(e);
                    }
                }
            }
        }

        Ok(())
    }

    /// Pulls the complete index for `folder_id` from a paired peer,
    /// downloads missing chunks, and applies remote changes and deletions.
    pub async fn sync_folder_from_peer(
        &self,
        peer_device_id: &str,
        peer_addr: SocketAddr,
        folder_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let (_endpoint, connection) = self.connect_to_peer(peer_device_id, peer_addr).await?;
        let _session = self.track_connection(peer_device_id, &connection)?;
        self.check_transfer(folder_id, Some(peer_device_id))?;
        let index_req = P2PMessage::IndexRequest {
            folder_id: folder_id.to_string(),
        };
        let response = Self::send_on_connection(&connection, &index_req).await?;

        if let Some(P2PMessage::IndexResponse {
            folder_id: resp_folder_id,
            files,
            revisions,
            chunk_lists,
        }) = response
        {
            if resp_folder_id != folder_id {
                connection.close(0u32.into(), b"folder mismatch");
                return Err("Index response folder ID mismatch".into());
            }

            self.apply_remote_index(
                folder_id,
                &files,
                &revisions,
                &chunk_lists,
                Some(&connection),
                Some(peer_device_id),
                Some(peer_addr),
            )
            .await?;
        } else {
            return Err("Peer did not return a folder index".into());
        }

        connection.close(0u32.into(), b"sync complete");
        Ok(())
    }

    /// Broadcasts a FileNotice to all active paired cluster peers.
    pub async fn broadcast_file_notice(
        &self,
        folder_id: &str,
        relative_path: &str,
        revision_hash: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        if !self
            .sync_engine
            .storage()
            .get_folder(folder_id)?
            .is_some_and(|folder| !folder.is_paused && folder.parsed_sync_mode().can_send())
        {
            return Ok(());
        }
        let rev_rec = match self.sync_engine.storage().get_revision(revision_hash)? {
            Some(r) => r,
            None => return Ok(()),
        };
        let chunk_hashes = self
            .sync_engine
            .storage()
            .get_revision_chunks(revision_hash)?;
        if !self
            .sync_engine
            .storage()
            .get_file(folder_id, relative_path)?
            .is_some_and(|file| !file.is_deleted && file.current_revision == revision_hash)
        {
            return Ok(());
        }

        let mut parent_hashes = Vec::new();
        if let Some(p1) = &rev_rec.parent_1 {
            parent_hashes.push(p1.clone());
        }
        if let Some(p2) = &rev_rec.parent_2 {
            parent_hashes.push(p2.clone());
        }

        let rev_node = RevisionNode {
            revision_hash: rev_rec.revision_hash.clone(),
            parent_hashes,
            manifest_hash: rev_rec.manifest_hash.clone(),
            author_device_id: rev_rec.author_device.clone(),
            sequence_number: rev_rec.sequence_number,
            file_size: rev_rec.file_size,
            mtime_nanos: rev_rec.created_at,
        };

        let ancestors = self.revision_history(&rev_node.parent_hashes)?;
        let confirm_restore = ancestors.iter().any(|r| {
            r.manifest_hash == crate::dag::DELETION_MANIFEST
                && rev_node.parent_hashes.contains(&r.revision_hash)
        });
        let notice = P2PMessage::FileNotice {
            confirm_restore,
            ancestors,
            folder_id: folder_id.to_string(),
            relative_path: relative_path.to_string(),
            revision: rev_node,
            chunk_hashes,
            is_deleted: false,
        };

        let direct = self
            .peers
            .lock()
            .await
            .values()
            .map(|peer| (peer.device_id.clone(), peer.addr))
            .collect::<HashMap<_, _>>();
        let shared = self.sync_engine.storage().list_folder_devices(folder_id)?;
        // An undo or a keep-file decision may race with the initial index pull.
        // Retry only these revisions and re-resolve the route on every attempt.
        if confirm_restore {
            for peer in shared {
                if peer == self.identity.device_id {
                    continue;
                }
                let manager = self.clone();
                let restore = notice.clone();
                tokio::spawn(async move {
                    if let Err(error) = manager.deliver_restore(&peer, &restore).await {
                        tracing::warn!(%error, "Restore delivery deferred until the next index sync");
                    }
                });
            }
            return Ok(());
        }
        let ttl = self.sync_engine.peer_presence().ttl();
        let mut relayed = self.relay_peers.lock().await;
        relayed.retain(|_, (_, seen)| seen.elapsed() < ttl);
        let mut targets = direct
            .into_iter()
            .map(|(id, address)| (id, (Some(address), None)))
            .collect::<HashMap<_, _>>();
        for (id, (address, _)) in relayed.iter() {
            if shared.contains(id) {
                targets.entry(id.clone()).or_default().1 = Some(*address);
            }
        }
        drop(relayed);

        for (peer_id, (direct, relay)) in targets {
            if peer_id == self.identity.device_id || !shared.contains(&peer_id) {
                continue;
            }
            let notice = notice.clone();
            let manager = self.clone();
            tokio::spawn(async move {
                if let Some(address) = direct {
                    if relay.is_none() {
                        let _ = manager.request_peer(&peer_id, address, notice).await;
                        return;
                    }
                    if let Ok(Ok((_endpoint, connection))) = tokio::time::timeout(
                        Duration::from_secs(4),
                        manager.connect_to_peer(&peer_id, address),
                    )
                    .await
                    {
                        let _ = manager
                            .request_on_connection(&peer_id, &connection, &notice)
                            .await;
                        return;
                    }
                }
                if let Some(address) = relay {
                    let _ = manager.request_peer(&peer_id, address, notice).await;
                }
            });
        }

        Ok(())
    }

    async fn deliver_restore(
        &self,
        peer: &str,
        notice: &P2PMessage,
    ) -> Result<(), crate::BoxError> {
        let P2PMessage::FileNotice {
            folder_id,
            relative_path,
            revision,
            ..
        } = notice
        else {
            return Err("Expected a restored file".into());
        };
        let db = self.sync_engine.storage();
        for delay in [0, 2, 4] {
            if delay > 0 {
                tokio::time::sleep(Duration::from_secs(delay)).await;
            }
            if !db
                .get_folder(folder_id)?
                .is_some_and(|f| !f.is_paused && f.parsed_sync_mode().can_send())
                || !db
                    .get_device(peer)?
                    .is_some_and(|d| d.is_trusted && !d.is_paused)
                || !db
                    .list_folder_devices(folder_id)?
                    .iter()
                    .any(|id| id == peer)
                || !db
                    .get_file(folder_id, relative_path)?
                    .is_some_and(|f| !f.is_deleted && f.current_revision == revision.revision_hash)
            {
                return Ok(());
            }
            let Some(address) = self.folder_peer_route(peer).await else {
                continue;
            };
            let Ok(Ok((_endpoint, connection))) =
                tokio::time::timeout(Duration::from_secs(4), self.connect_to_peer(peer, address))
                    .await
            else {
                continue;
            };
            if matches!(self.request_on_connection(peer, &connection, notice).await,
                Ok(Some(P2PMessage::RestoreAck { revision_hash })) if revision_hash == revision.revision_hash)
            {
                return Ok(());
            }
        }
        Err("No acknowledgement of restored revision".into())
    }

    /// Spawns the QUIC server loop handling incoming peer connections.
    pub async fn run_server(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let bind_addr = SocketAddr::from(([0, 0, 0, 0], self.p2p_port));
        let endpoint = match self.create_quic_server(bind_addr) {
            Ok(ep) => ep,
            Err(e) => {
                warn!("Unable to start QUIC server on {}: {}", bind_addr, e);
                return Ok(());
            }
        };

        info!("Synapse Core QUIC P2P listening on {}", bind_addr);
        self.accept_quic_connections(endpoint, Arc::new(self.clone()))
            .await;
        Ok(())
    }

    async fn accept_quic_connections(&self, endpoint: Endpoint, manager: Arc<Self>) {
        while let Some(conn) = endpoint.accept().await {
            let manager = manager.clone();
            tokio::spawn(async move {
                if let Ok(connection) = conn.await {
                    let _ = handle_quic_connection(connection, manager).await;
                }
            });
        }
    }
}

fn relay_session_proof(conn: &quinn::Connection) -> Result<[u8; 32], crate::BoxError> {
    let mut proof = [0; 32];
    conn.export_keying_material(&mut proof, b"synapse-relay-session-v1", b"")
        .map_err(|_| "Could not bind device authentication to the relay connection")?;
    Ok(proof)
}

fn verify_relay_hello(conn: &quinn::Connection, device_id: &str, signature: &str) -> bool {
    let mut key = [0; 32];
    let mut sig = [0; 64];
    if hex::decode_to_slice(device_id, &mut key).is_err()
        || hex::decode_to_slice(signature, &mut sig).is_err()
    {
        return false;
    }
    let (Ok(key), Ok(proof)) = (VerifyingKey::from_bytes(&key), relay_session_proof(conn)) else {
        return false;
    };
    key.verify_strict(&proof, &Signature::from_bytes(&sig))
        .is_ok()
}

/// Handles incoming streams on an active QUIC connection.
async fn handle_quic_connection(
    conn: quinn::Connection,
    manager: Arc<P2PManager>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let remote_addr = conn.remote_address();
    let relayed = local_relay::is_relayed(remote_addr);
    let mut authenticated_peer_id: Option<String> = None;
    let mut verified_identity = false;
    let mut session = None;
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let buf = match recv.read_to_end(16 * 1024 * 1024).await {
            Ok(buf) => buf,
            Err(_) => continue,
        };
        let message = match serde_json::from_slice::<P2PMessage>(&buf) {
            Ok(message) => message,
            Err(_) => continue,
        };

        if let P2PMessage::RelayHello {
            device_id,
            signature,
        } = &message
        {
            if authenticated_peer_id.is_none()
                && (!relayed || local_relay::address_for(device_id) == Some(remote_addr))
                && manager
                    .sync_engine
                    .storage()
                    .get_device(device_id)?
                    .is_some_and(|device| !device.is_paused && device.is_trusted)
                && verify_relay_hello(&conn, device_id, signature)
            {
                authenticated_peer_id = Some(device_id.clone());
                verified_identity = true;
                if relayed {
                    manager.record_relay_contact(device_id, remote_addr).await;
                }
                send.write_all(&serde_json::to_vec(&P2PMessage::RelayHelloAck)?)
                    .await?;
            }
            let _ = send.finish();
            continue;
        }

        if let P2PMessage::Hello { device_id, .. } = &message {
            if authenticated_peer_id.is_some() {
                send.finish()?;
                continue;
            }
            let is_trusted = manager
                .sync_engine
                .storage()
                .get_device(device_id)
                .ok()
                .flatten()
                .is_some_and(|device| !device.is_paused && device.is_trusted);
            if !is_trusted || relayed {
                let _ = send.finish();
                continue;
            }
            authenticated_peer_id = Some(device_id.clone());
        } else if authenticated_peer_id.is_none() {
            warn!("Rejected unauthenticated P2P request from {}", remote_addr);
            let _ = send.finish();
            continue;
        }

        let Some(peer) = authenticated_peer_id.as_deref() else {
            continue;
        };
        if session.is_none() {
            session = Some(manager.track_connection(peer, &conn)?);
        }
        let db = manager.sync_engine.storage();
        let allowed = match &message {
            P2PMessage::FileNotice { folder_id, .. }
            | P2PMessage::DeletionNotice { folder_id, .. }
            | P2PMessage::IndexRequest { folder_id }
            | P2PMessage::IndexResponse { folder_id, .. } => {
                manager.check_transfer(folder_id, Some(peer)).is_ok()
            }
            P2PMessage::ChunkRequest { chunk_hash }
            | P2PMessage::EncryptedChunkRequest { chunk_hash } => {
                db.chunk_shared_with_device(chunk_hash, peer)?
            }
            _ => true,
        };
        if !allowed {
            send.finish()?;
            continue;
        }
        if let P2PMessage::FolderShares(snapshot) = &message {
            if verified_identity {
                if let Some(peer) = authenticated_peer_id.as_deref() {
                    manager.receive_folder_offers(peer, snapshot)?;
                    // Answer over the same connection even when we cannot dial back.
                    let reply = if snapshot.exchange {
                        manager.share_message(peer)?
                    } else {
                        P2PMessage::FolderSharesAck
                    };
                    send.write_all(&serde_json::to_vec(&reply)?).await?;
                }
            }
            send.finish()?;
            continue;
        }

        if let P2PMessage::DeletionNotice {
            folder_id,
            relative_path,
            revision,
            ancestors,
        } = &message
        {
            if let Some(peer) = authenticated_peer_id
                .as_deref()
                .filter(|_| verified_identity)
            {
                let storage = manager.sync_engine.storage();
                if storage
                    .get_device(peer)?
                    .is_some_and(|device| device.is_trusted && !device.is_paused)
                    && storage
                        .list_folder_devices(folder_id)?
                        .iter()
                        .any(|id| id == peer)
                {
                    manager.import_revision_history(&revision.parent_hashes, ancestors)?;
                    match manager
                        .sync_engine
                        .reconcile_deletion(folder_id, relative_path, revision)
                    {
                        Ok(()) => {
                            let reply = P2PMessage::DeletionAck {
                                revision_hash: revision.revision_hash.clone(),
                            };
                            send.write_all(&serde_json::to_vec(&reply)?).await?;
                        }
                        Err(error) => tracing::debug!(%error, "Deletion deferred"),
                    }
                }
            }
            send.finish()?;
            continue;
        }

        if relayed {
            let Some(peer) = authenticated_peer_id.as_deref() else {
                continue;
            };
            let storage = manager.sync_engine.storage();
            let active = storage
                .get_device(peer)?
                .is_some_and(|device| device.is_trusted && !device.is_paused);
            let authorized = match &message {
                P2PMessage::FileNotice { folder_id, .. }
                | P2PMessage::IndexRequest { folder_id } => storage
                    .list_folder_devices(folder_id)?
                    .iter()
                    .any(|id| id == peer),
                P2PMessage::ChunkRequest { chunk_hash } => {
                    storage.chunk_shared_with_device(chunk_hash, peer)?
                }
                _ => false,
            };
            if !active || !authorized {
                let _ = send.finish();
                continue;
            }
        }

        if matches!(message, P2PMessage::ClusterDevicesAnnouncement { .. }) {
            let _ = send.finish();
            continue;
        }

        if let P2PMessage::FileNotice {
            confirm_restore,
            folder_id,
            relative_path,
            revision,
            ancestors,
            chunk_hashes,
            is_deleted,
        } = &message
        {
            let storage = manager.sync_engine.storage();
            let accepted = authenticated_peer_id.as_deref().is_some_and(|peer| {
                storage
                    .list_folder_devices(folder_id)
                    .is_ok_and(|ids| ids.iter().any(|id| id == peer))
            });
            if accepted
                && storage
                    .get_folder(folder_id)?
                    .is_some_and(|folder| !folder.is_paused)
            {
                if *is_deleted {
                    if verified_identity {
                        let mut history = ancestors.clone();
                        history.push(revision.record());
                        let deletion = crate::engine::deletions::legacy_deletion(
                            revision.revision_hash.clone(),
                        );
                        manager.import_revision_history(&deletion.parent_hashes, &history)?;
                        let _ = manager.sync_engine.reconcile_deletion(
                            folder_id,
                            relative_path,
                            &deletion,
                        );
                    }
                } else {
                    manager.import_revision_history(&revision.parent_hashes, ancestors)?;
                    match manager
                        .fetch_chunks_and_reconcile(
                            folder_id,
                            relative_path,
                            revision,
                            chunk_hashes,
                            Some(&conn),
                            authenticated_peer_id.as_deref(),
                            Some(remote_addr),
                        )
                        .await
                    {
                        Ok(()) if *confirm_restore => {
                            let ack = P2PMessage::RestoreAck {
                                revision_hash: revision.revision_hash.clone(),
                            };
                            send.write_all(&serde_json::to_vec(&ack)?).await?;
                        }
                        Ok(()) => {}
                        Err(error) => {
                            tracing::warn!(%error, "Could not apply incoming file notice")
                        }
                    }
                }
            }
            let _ = send.finish();
            continue;
        }

        if let Ok(Some(reply)) = manager.handle_p2p_message(message, Some(remote_addr)).await {
            if let Ok(reply_bytes) = serde_json::to_vec(&reply) {
                let _ = send.write_all(&reply_bytes).await;
            }
        }
        let _ = send.finish();
    }
    Ok(())
}
