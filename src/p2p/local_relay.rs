use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use futures_util::{stream, SinkExt, StreamExt};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, Endpoint, EndpointConfig, TokioRuntime, UdpPoller};
use rand::RngCore;
use reqwest::Url;
use tokio::sync::{mpsc, Semaphore};
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message as ClientMessage};

use super::P2PManager;
use crate::BoxError;

type DeviceKey = [u8; 32];
type Routes = Arc<RwLock<HashMap<SocketAddr, DeviceKey>>>;
const FRAME_LIMIT: usize = 2048;
const TIMEOUT: Duration = Duration::from_secs(4);
const QUEUE: usize = 128;
const RELAY_PREFIX: [u8; 4] = [0xfd, 0x53, 0x59, 0x4e];

type Sessions = Arc<Mutex<HashMap<DeviceKey, mpsc::Sender<Vec<u8>>>>>;

#[derive(Clone)]
struct TunnelServer {
    sessions: Sessions,
    capacity: Arc<Semaphore>,
}

pub(super) fn router() -> Router {
    Router::new()
        .route("/v1/sync/tunnel", get(upgrade))
        .with_state(TunnelServer {
            sessions: Sessions::default(),
            capacity: Arc::new(Semaphore::new(128)),
        })
}

async fn upgrade(State(state): State<TunnelServer>, ws: WebSocketUpgrade) -> impl IntoResponse {
    let Ok(permit) = state.capacity.clone().try_acquire_owned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    ws.max_frame_size(FRAME_LIMIT)
        .max_message_size(FRAME_LIMIT)
        .on_upgrade(move |socket| async move {
            let _permit = permit;
            let _ = serve_tunnel(socket, state.sessions).await;
        })
}

fn authentication_bytes(challenge: &[u8]) -> Vec<u8> {
    let mut bytes = b"synapse-local-sync-v1\0".to_vec();
    bytes.extend_from_slice(challenge);
    bytes
}

async fn serve_tunnel(mut socket: WebSocket, sessions: Sessions) -> Result<(), BoxError> {
    let mut challenge = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    tokio::time::timeout(TIMEOUT, socket.send(Message::Binary(challenge.to_vec()))).await??;
    let Some(Ok(Message::Binary(proof))) = tokio::time::timeout(TIMEOUT, socket.recv()).await?
    else {
        return Ok(());
    };
    let Some((device, signature)) = proof.split_first_chunk::<32>() else {
        return Ok(());
    };
    let signature = Signature::from_slice(signature)?;
    VerifyingKey::from_bytes(device)?
        .verify_strict(&authentication_bytes(&challenge), &signature)?;
    let (tx, mut rx) = mpsc::channel(QUEUE);
    sessions.lock().unwrap().insert(*device, tx.clone());
    if tokio::time::timeout(TIMEOUT, socket.send(Message::Binary(Vec::new())))
        .await
        .is_ok_and(|result| result.is_ok())
    {
        loop {
            tokio::select! {
                incoming = socket.recv() => match incoming {
                    Some(Ok(Message::Binary(mut packet))) => {
                        let Some((recipient, data)) = packet.split_first_chunk::<32>() else { continue; };
                        if data.is_empty() || recipient == device { continue; }
                        let route = sessions.lock().unwrap().get(recipient).cloned();
                        if let Some(route) = route {
                            packet[..32].copy_from_slice(device);
                            let _ = route.try_send(packet);
                        }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                },
                Some(packet) = rx.recv() => {
                    if !tokio::time::timeout(TIMEOUT, socket.send(Message::Binary(packet)))
                        .await.is_ok_and(|result| result.is_ok()) {
                        break;
                    }
                }
            }
            if !sessions
                .lock()
                .unwrap()
                .get(device)
                .is_some_and(|sender| sender.same_channel(&tx))
            {
                break;
            }
        }
    }
    let mut sessions = sessions.lock().unwrap();
    if sessions
        .get(device)
        .is_some_and(|sender| sender.same_channel(&tx))
    {
        sessions.remove(device);
    }
    Ok(())
}

fn key_for(id: &str) -> Option<DeviceKey> {
    let mut key = [0; 32];
    hex::decode_to_slice(id, &mut key).ok()?;
    Some(key)
}

fn address_for_key(key: &DeviceKey) -> SocketAddr {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&RELAY_PREFIX);
    bytes[4..].copy_from_slice(&blake3::hash(key).as_bytes()[..12]);
    SocketAddr::new(Ipv6Addr::from(bytes).into(), super::DEFAULT_P2P_PORT)
}

pub(super) fn address_for(id: &str) -> Option<SocketAddr> {
    key_for(id).map(|key| address_for_key(&key))
}

pub(super) fn is_relayed(address: SocketAddr) -> bool {
    matches!(address.ip(), IpAddr::V6(ip) if ip.octets().starts_with(&RELAY_PREFIX))
}

#[derive(Debug)]
struct RelaySocket {
    address: SocketAddr,
    allowed: Routes,
    outgoing: mpsc::Sender<Vec<u8>>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
}

#[derive(Debug)]
struct RelayPoller;

impl UdpPoller for RelayPoller {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(RelayPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let source = self.allowed.read().unwrap();
        let Some(recipient) = source.get(&transmit.destination) else {
            return Ok(());
        };
        let mut packet = Vec::with_capacity(32 + transmit.contents.len());
        packet.extend_from_slice(recipient);
        packet.extend_from_slice(transmit.contents);
        // A full queue drops a datagram. QUIC handles it as normal packet loss.
        let _ = self.outgoing.try_send(packet);
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut incoming = self.incoming.lock().unwrap();
        loop {
            let packet = match incoming.poll_recv(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()))
                }
                Poll::Ready(Some(packet)) => packet,
            };
            let Some((key, payload)) = packet.split_first_chunk::<32>() else {
                continue;
            };
            let address = address_for_key(key);
            if self.allowed.read().unwrap().get(&address) != Some(key)
                || payload.len() > buffers[0].len()
            {
                continue;
            }
            buffers[0][..payload.len()].copy_from_slice(payload);
            meta[0] = RecvMeta {
                addr: address,
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: Some(self.address.ip()),
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.address)
    }
}

impl P2PManager {
    pub(crate) fn start_local_relay(
        &self,
        endpoint: &str,
    ) -> Result<Option<tokio::task::JoinHandle<()>>, BoxError> {
        let endpoint = super::pairing::relay_base(endpoint)?;
        if endpoint.scheme() != "http" {
            return Ok(None);
        }
        // The pairing URL validator accepts plain HTTP only for loopback.
        let mut url = endpoint.join("v1/sync/tunnel")?;
        url.set_scheme("ws")
            .map_err(|_| "Invalid local sync relay URL")?;
        let manager = self.clone();
        Ok(Some(tokio::spawn(async move {
            loop {
                if let Err(error) = manager.run_local_relay(&url).await {
                    tracing::debug!(%error, "Local sync relay disconnected");
                }
                *manager.relay_endpoint.lock().await = None;
                manager.relay_peers.lock().await.clear();
                tokio::time::sleep(TIMEOUT).await;
            }
        })))
    }

    async fn run_local_relay(&self, url: &Url) -> Result<(), BoxError> {
        let config = WebSocketConfig {
            max_message_size: Some(FRAME_LIMIT),
            max_frame_size: Some(FRAME_LIMIT),
            ..Default::default()
        };
        // Connect directly to the validated loopback address. In particular, do not
        // follow HTTP redirects away from the local relay.
        let host = url
            .host_str()
            .ok_or("Local sync relay is missing its host")?;
        let ip = host.trim_matches(['[', ']']).parse::<IpAddr>()?;
        let tcp = tokio::time::timeout(
            TIMEOUT,
            tokio::net::TcpStream::connect(SocketAddr::new(
                ip,
                url.port_or_known_default()
                    .ok_or("Local relay port is missing")?,
            )),
        )
        .await??;
        tcp.set_nodelay(true)?;
        let (mut socket, _) = tokio::time::timeout(
            TIMEOUT,
            tokio_tungstenite::client_async_with_config(url.as_str(), tcp, Some(config)),
        )
        .await??;
        let Some(Ok(ClientMessage::Binary(challenge))) =
            tokio::time::timeout(TIMEOUT, socket.next()).await?
        else {
            return Err("Local sync relay did not send a challenge".into());
        };
        if challenge.len() != 32 {
            return Err("Invalid local sync relay challenge".into());
        }
        let signature = self
            .identity
            .signing_key
            .sign(&authentication_bytes(&challenge));
        let mut proof = Vec::with_capacity(96);
        proof.extend_from_slice(self.identity.verifying_key.as_bytes());
        proof.extend_from_slice(&signature.to_bytes());
        tokio::time::timeout(TIMEOUT, socket.send(ClientMessage::Binary(proof))).await??;
        if !matches!(tokio::time::timeout(TIMEOUT, socket.next()).await?, Some(Ok(ClientMessage::Binary(data))) if data.is_empty())
        {
            return Err("Local sync relay rejected the device".into());
        }

        let (outgoing, mut send_packets) = mpsc::channel(QUEUE);
        let (receive_packets, incoming) = mpsc::channel(QUEUE);
        let allowed = Routes::default();
        let quic = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(self.quic_server_config()?),
            Arc::new(RelaySocket {
                address: address_for_key(self.identity.verifying_key.as_bytes()),
                allowed: allowed.clone(),
                outgoing,
                incoming: Mutex::new(incoming),
            }),
            Arc::new(TokioRuntime),
        )?;
        *self.relay_endpoint.lock().await = Some(quic.clone());

        let exchange = async {
            let mut keepalive = tokio::time::interval(Duration::from_secs(15));
            loop {
                let outgoing = tokio::select! {
                    Some(packet) = send_packets.recv() => Some(ClientMessage::Binary(packet)),
                    _ = keepalive.tick() => Some(ClientMessage::Ping(Vec::new())),
                    message = socket.next() => match message {
                        Some(Ok(ClientMessage::Binary(packet))) if packet.len() > 32 => {
                            let _ = receive_packets.try_send(packet);
                            None
                        }
                        Some(Ok(ClientMessage::Ping(_) | ClientMessage::Pong(_))) => None,
                        _ => break,
                    },
                };
                if let Some(outgoing) = outgoing {
                    tokio::time::timeout(TIMEOUT, socket.send(outgoing)).await??;
                }
            }
            Ok::<_, BoxError>(())
        };

        let probes = async {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                let devices = self
                    .sync_engine
                    .storage()
                    .list_devices()
                    .unwrap_or_default();
                let active = devices
                    .into_iter()
                    .filter(|device| {
                        device.is_trusted && !device.is_paused && device.cert_name.is_some()
                    })
                    .filter_map(|device| Some((key_for(&device.device_id)?, device)))
                    .collect::<Vec<_>>();
                *allowed.write().unwrap() = active
                    .iter()
                    .map(|(key, _)| (address_for_key(key), *key))
                    .collect();
                stream::iter(active)
                    .for_each_concurrent(8, |(key, device)| async move {
                        if let Ok(Ok((_, connection))) = tokio::time::timeout(
                            TIMEOUT,
                            self.connect_to_peer(&device.device_id, address_for_key(&key)),
                        )
                        .await
                        {
                            self.record_relay_contact(&device.device_id, address_for_key(&key))
                                .await;
                            connection.close(0u32.into(), b"probe complete");
                        }
                    })
                    .await;
            }
        };

        let manager = Arc::new(self.clone());
        let result = tokio::select! {
            result = exchange => result,
            _ = self.accept_quic_connections(quic.clone(), manager) => Ok(()),
            _ = probes => Ok(()),
        };
        quic.close(0u32.into(), b"relay disconnected");
        result
    }
}
