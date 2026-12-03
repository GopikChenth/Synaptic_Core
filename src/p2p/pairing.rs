//! Explicit, signed pairing requests sent on the LAN or through the pairing relay.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

mod relay;
pub(super) use relay::relay_base;
pub use relay::serve_pairing_relay;

use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde::{Deserialize, Serialize};
use tokio::net::UdpSocket;
use uuid::Uuid;

use super::{identity::normalize_device_id, P2PManager};
use crate::conflict::CoreEvent;
use crate::storage::{DeviceRecord, PendingDeviceRecord};
use crate::BoxError;

const REQUEST_LIFETIME_SECS: i64 = 180;
const MAX_INCOMING: usize = 128;
const SIGNATURE_CONTEXT: &[u8] = b"synapse-pairing-v1\0";

#[derive(Clone, Debug, Deserialize)]
pub struct PairingRequest {
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    #[serde(default)]
    pub is_paused: bool,
    #[serde(default)]
    pub introducer: bool,
    #[serde(default)]
    pub shared_folders: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
enum MessageKind {
    Invite,
    Accept,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Message {
    kind: MessageKind,
    sender: String,
    recipient: String,
    name: String,
    cert_pin: String,
    nonce: Uuid,
    expires: i64,
    discovery_port: u16,
    p2p_port: u16,
}

impl Message {
    fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = SIGNATURE_CONTEXT.to_vec();
        bytes.extend(serde_json::to_vec(self).expect("pairing fields are serializable"));
        bytes
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct SignedMessage {
    pairing: Message,
    signature: String,
}

impl SignedMessage {
    fn is_valid_for(&self, local_id: &str, now: i64) -> bool {
        let packet = &self.pairing;
        if packet.recipient != local_id
            || packet.sender == local_id
            || packet.expires <= now
            || packet.expires > now + REQUEST_LIFETIME_SECS + 60
            || packet.name.len() > 240
            || packet.discovery_port == 0
            || packet.p2p_port == 0
            || packet.cert_pin.len() > 1200
            || hex::decode(&packet.cert_pin).is_err()
            || packet.cert_pin.is_empty()
        {
            return false;
        }
        let mut key = [0; 32];
        let mut sig = [0; 64];
        if hex::decode_to_slice(&packet.sender, &mut key).is_err()
            || hex::decode_to_slice(&self.signature, &mut sig).is_err()
        {
            return false;
        }
        let Ok(key) = VerifyingKey::from_bytes(&key) else {
            return false;
        };
        key.verify_strict(&packet.signing_bytes(), &Signature::from_bytes(&sig))
            .is_ok()
    }
}

#[derive(Clone)]
struct Outgoing {
    request: PairingRequest,
    message: Message,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Pending,
    Accepted,
    Dismissed,
}

#[derive(Clone)]
struct Incoming {
    message: Message,
    source: Option<IpAddr>,
    received_at: i64,
    decision: Decision,
}

impl Incoming {
    fn pending(&self) -> PendingDeviceRecord {
        PendingDeviceRecord {
            device_id: self.message.sender.clone(),
            name: self.message.name.clone(),
            address: self.source.map_or_else(String::new, |ip| {
                SocketAddr::new(ip, self.message.p2p_port).to_string()
            }),
            received_at: self.received_at,
            cert_pin: Some(self.message.cert_pin.clone()),
        }
    }
}

#[derive(Default)]
pub(super) struct Pairings {
    outgoing: HashMap<String, Outgoing>,
    incoming: HashMap<String, Incoming>,
    discovered: HashMap<String, (IpAddr, i64)>,
}

impl Pairings {
    fn discard_expired(&mut self, now: i64) {
        self.incoming
            .retain(|_, invite| invite.message.expires > now);
        self.outgoing
            .retain(|_, invite| invite.message.expires > now);
        self.discovered.retain(|_, (_, expires)| *expires > now);
    }
}

impl P2PManager {
    pub(super) async fn remember_discovered_address(&self, id: &str, source: IpAddr) {
        if id.len() != 64 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let mut state = self.pairings.lock().await;
        state.discard_expired(now);
        if state.discovered.len() < MAX_INCOMING || state.discovered.contains_key(id) {
            state.discovered.insert(id.to_owned(), (source, now + 30));
        }
    }

    fn pairing_message(
        &self,
        kind: MessageKind,
        recipient: String,
        nonce: Uuid,
        expires: i64,
    ) -> Message {
        Message {
            kind,
            sender: self.identity.device_id.clone(),
            recipient,
            name: self
                .device_name
                .chars()
                .scan(0, |length, ch| {
                    *length += ch.len_utf8();
                    (*length <= 240).then_some(ch)
                })
                .collect(),
            cert_pin: self.tls_identity.certificate_pin(),
            nonce,
            expires,
            discovery_port: self
                .discovery_port
                .load(std::sync::atomic::Ordering::Relaxed),
            p2p_port: self.p2p_port,
        }
    }

    fn sign_pairing_message(&self, message: Message) -> SignedMessage {
        let signature = self.identity.signing_key.sign(&message.signing_bytes());
        SignedMessage {
            pairing: message,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    pub async fn request_pairing(&self, mut request: PairingRequest) -> Result<(), BoxError> {
        let id = normalize_device_id(&request.device_id)?;
        if id.len() != 64
            || !id.bytes().all(|c| c.is_ascii_hexdigit())
            || id == self.identity.device_id
        {
            return Err("Enter the other Synapse device's ID.".into());
        }
        request.device_id = id.clone();
        let now = chrono::Utc::now().timestamp();
        let message = self.pairing_message(
            MessageKind::Invite,
            id.clone(),
            Uuid::new_v4(),
            now + REQUEST_LIFETIME_SECS,
        );
        if message.discovery_port == 0 || message.p2p_port == 0 {
            return Err("The local pairing listener is unavailable.".into());
        }
        let mut state = self.pairings.lock().await;
        state.discard_expired(now);
        if state.outgoing.len() >= MAX_INCOMING && !state.outgoing.contains_key(&id) {
            return Err("Too many active pairing requests.".into());
        }
        state.outgoing.insert(id, Outgoing { request, message });
        Ok(())
    }

    pub(super) async fn send_pairing_requests(&self, socket: &UdpSocket, broadcast: SocketAddr) {
        let (requests, discovered) = {
            let mut state = self.pairings.lock().await;
            state.discard_expired(chrono::Utc::now().timestamp());
            (
                state.outgoing.values().cloned().collect::<Vec<_>>(),
                state.discovered.clone(),
            )
        };
        for request in requests {
            let direct = request.request.addresses.iter().find_map(|address| {
                if let Some(address) = address.strip_prefix("udp://") {
                    return address.parse::<SocketAddr>().ok();
                }
                let address = address
                    .split_once("://")
                    .map_or(address.as_str(), |(_, address)| address);
                address
                    .parse::<IpAddr>()
                    .ok()
                    .or_else(|| {
                        address
                            .parse::<SocketAddr>()
                            .ok()
                            .map(|address| address.ip())
                    })
                    .map(|ip| SocketAddr::new(ip, broadcast.port()))
            });
            let cached = discovered
                .get(&request.message.recipient)
                .map(|(ip, _)| SocketAddr::new(*ip, broadcast.port()));
            let Ok(datagram) = serde_json::to_vec(&self.sign_pairing_message(request.message))
            else {
                continue;
            };
            let _ = socket.send_to(&datagram, broadcast).await;
            if let Some(address) = direct.or(cached) {
                let _ = socket.send_to(&datagram, address).await;
            }
        }
    }

    pub async fn pending_pairing_requests(&self) -> Vec<PendingDeviceRecord> {
        let mut state = self.pairings.lock().await;
        state.discard_expired(chrono::Utc::now().timestamp());
        let mut pending = state
            .incoming
            .values()
            .filter(|request| request.decision == Decision::Pending)
            .map(Incoming::pending)
            .collect::<Vec<_>>();
        pending.sort_by_key(|request| std::cmp::Reverse(request.received_at));
        pending
    }

    pub async fn dismiss_pairing_request(&self, id: &str) -> bool {
        let mut state = self.pairings.lock().await;
        state.discard_expired(chrono::Utc::now().timestamp());
        if let Some(request) = state
            .incoming
            .get_mut(id)
            .filter(|request| request.decision != Decision::Accepted)
        {
            request.decision = Decision::Dismissed;
            true
        } else {
            false
        }
    }

    pub async fn remove_paired_device(&self, id: &str) -> Result<(), BoxError> {
        let mut state = self.pairings.lock().await;
        self.sync_engine.storage().remove_device(id)?;
        state.outgoing.remove(id);
        if let Some(request) = state.incoming.get_mut(id) {
            request.decision = Decision::Dismissed;
        }
        Ok(())
    }

    pub async fn accept_pairing_request(&self, id: &str) -> Result<bool, BoxError> {
        let request = {
            let mut state = self.pairings.lock().await;
            state.discard_expired(chrono::Utc::now().timestamp());
            let Some(request) = state.incoming.get_mut(id) else {
                return Ok(false);
            };
            if request.decision == Decision::Dismissed {
                return Ok(false);
            }
            if request.decision == Decision::Pending {
                let device = request.pending();
                self.sync_engine.storage().add_device(&DeviceRecord {
                    device_id: device.device_id.clone(),
                    name: device.name.clone(),
                    addresses: request
                        .source
                        .into_iter()
                        .map(|_| device.address.clone())
                        .collect(),
                    is_paused: false,
                    is_trusted: true,
                    introducer: false,
                    cert_name: device.cert_pin,
                    created_at: device.received_at,
                })?;
                request.decision = Decision::Accepted;
                let _ = self.event_sender.send(CoreEvent::DevicePaired {
                    device_id: device.device_id,
                    name: device.name,
                });
            }
            request.clone()
        };
        if let Some(source) = request.source {
            self.reply_to_invite(&request.message, source).await;
            self.record_paired_contact(&request.message, source).await;
        }
        Ok(true)
    }

    async fn record_paired_contact(&self, message: &Message, source: IpAddr) {
        let active = self
            .sync_engine
            .storage()
            .get_device(&message.sender)
            .ok()
            .flatten()
            .is_some_and(|device| device.is_trusted && !device.is_paused);
        if !active {
            return;
        }
        let address = SocketAddr::new(source, message.p2p_port);
        if Self::update_peer_info(
            &self.peers,
            &self.peer_count,
            self.sync_engine.peer_presence(),
            message.sender.clone(),
            message.name.clone(),
            address,
        )
        .await
        {
            let _ = self.event_sender.send(CoreEvent::PeerConnected {
                peer_id: message.sender.clone(),
                addr: address.to_string(),
            });
        }
    }

    fn pairing_reply(&self, invitation: &Message) -> Message {
        self.pairing_message(
            MessageKind::Accept,
            invitation.sender.clone(),
            invitation.nonce,
            invitation.expires,
        )
    }

    async fn reply_to_invite(&self, invitation: &Message, source: IpAddr) {
        let Ok(datagram) =
            serde_json::to_vec(&self.sign_pairing_message(self.pairing_reply(invitation)))
        else {
            return;
        };
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await {
            let _ = socket
                .send_to(
                    &datagram,
                    SocketAddr::new(source, invitation.discovery_port),
                )
                .await;
        }
    }

    pub(super) async fn handle_pairing_message(
        &self,
        packet: SignedMessage,
        source: Option<IpAddr>,
    ) -> Result<(), BoxError> {
        let now = chrono::Utc::now();
        if !packet.is_valid_for(&self.identity.device_id, now.timestamp()) {
            return Ok(());
        }
        let message = packet.pairing;
        let id = message.sender.clone();
        let storage = self.sync_engine.storage();
        let mut state = self.pairings.lock().await;
        state.discard_expired(now.timestamp());
        if message.kind == MessageKind::Accept {
            let Some(outgoing) = state.outgoing.get(&id) else {
                return Ok(());
            };
            if message.nonce != outgoing.message.nonce
                || message.expires != outgoing.message.expires
            {
                return Ok(());
            }
            let request = &outgoing.request;
            let mut addresses = request
                .addresses
                .iter()
                .filter(|address| {
                    !address.is_empty() && *address != "dynamic" && !address.starts_with("udp://")
                })
                .cloned()
                .collect::<Vec<_>>();
            if let Some(source) = source {
                let confirmed = SocketAddr::new(source, message.p2p_port).to_string();
                if !addresses.contains(&confirmed) {
                    addresses.insert(0, confirmed);
                }
            }
            let device = DeviceRecord {
                device_id: id.clone(),
                name: if request.name.trim().is_empty() {
                    message.name.clone()
                } else {
                    request.name.clone()
                },
                addresses,
                is_paused: request.is_paused,
                is_trusted: true,
                introducer: request.introducer,
                cert_name: Some(message.cert_pin.clone()),
                created_at: now.timestamp_millis(),
            };
            storage.add_device_with_shares(&device, &request.shared_folders)?;
            state.outgoing.remove(&id);
            let _ = self.event_sender.send(CoreEvent::DevicePaired {
                device_id: id,
                name: device.name,
            });
            drop(state);
            if let Some(source) = source {
                self.record_paired_contact(&message, source).await;
            }
        } else {
            if let Some(old) = state.incoming.get_mut(&id) {
                if old.message.nonce == message.nonce {
                    old.source = source.or(old.source);
                    if let (Decision::Accepted, Some(source)) = (old.decision, source) {
                        drop(state);
                        self.reply_to_invite(&message, source).await;
                    }
                    return Ok(());
                }
            }
            if let Some(device) = storage.get_device(&id)? {
                if device.is_trusted && device.cert_name.as_deref() == Some(&message.cert_pin) {
                    if source.is_none()
                        && (state.incoming.len() < MAX_INCOMING || state.incoming.contains_key(&id))
                    {
                        state.incoming.insert(
                            id,
                            Incoming {
                                message,
                                source,
                                received_at: now.timestamp_millis(),
                                decision: Decision::Accepted,
                            },
                        );
                    } else if let Some(source) = source {
                        drop(state);
                        self.reply_to_invite(&message, source).await;
                    }
                }
                return Ok(());
            }
            if state.incoming.len() >= MAX_INCOMING && !state.incoming.contains_key(&id) {
                return Ok(());
            }
            let request = Incoming {
                message,
                source,
                received_at: now.timestamp_millis(),
                decision: Decision::Pending,
            };
            let pending = request.pending();
            state.incoming.insert(id, request);
            let _ = self.event_sender.send(CoreEvent::DevicePending {
                device_id: pending.device_id,
                name: pending.name,
                address: pending.address,
            });
        }
        Ok(())
    }
}
