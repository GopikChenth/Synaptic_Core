use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use futures_util::{stream, StreamExt};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

use super::{Decision, MessageKind, P2PManager, SignedMessage};
use crate::BoxError;

const MAX_PACKETS: usize = 4096;
const MAX_PER_DEVICE: usize = 32;
const BODY_LIMIT: usize = 4096;
const POLL_CONTEXT: &str = "synapse-pairing-inbox-v1\0";

#[derive(Serialize, Deserialize)]
struct InboxProof {
    device_id: String,
    at: i64,
    signature: String,
}

impl InboxProof {
    fn challenge(device_id: &str, at: i64) -> String {
        format!("{POLL_CONTEXT}{device_id}:{at}")
    }

    fn verify(&self, now: i64) -> bool {
        if self.at.abs_diff(now) > 60 || !canonical_id(&self.device_id) {
            return false;
        }
        let mut key = [0; 32];
        let mut signature = [0; 64];
        if hex::decode_to_slice(&self.device_id, &mut key).is_err()
            || hex::decode_to_slice(&self.signature, &mut signature).is_err()
        {
            return false;
        }
        VerifyingKey::from_bytes(&key).is_ok_and(|key| {
            key.verify_strict(
                Self::challenge(&self.device_id, self.at).as_bytes(),
                &Signature::from_bytes(&signature),
            )
            .is_ok()
        })
    }
}

fn canonical_id(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

type Mailbox = std::sync::Arc<Mutex<Vec<SignedMessage>>>;

async fn deposit(State(mailbox): State<Mailbox>, Json(packet): Json<SignedMessage>) -> StatusCode {
    let now = chrono::Utc::now().timestamp();
    let message = &packet.pairing;
    if !canonical_id(&message.sender)
        || !canonical_id(&message.recipient)
        || !packet.is_valid_for(&message.recipient, now)
    {
        return StatusCode::BAD_REQUEST;
    }

    let mut mailbox = mailbox.lock().await;
    mailbox.retain(|item| item.pairing.expires > now);
    if let Some(existing) = mailbox.iter_mut().find(|item| {
        let old = &item.pairing;
        old.sender == message.sender
            && old.recipient == message.recipient
            && old.kind == message.kind
            && (old.kind == MessageKind::Invite || old.nonce == message.nonce)
    }) {
        if existing.pairing.expires <= message.expires {
            *existing = packet;
        }
        return StatusCode::NO_CONTENT;
    }
    if mailbox.len() >= MAX_PACKETS
        || mailbox
            .iter()
            .filter(|item| item.pairing.sender == message.sender)
            .count()
            >= MAX_PER_DEVICE
        || mailbox
            .iter()
            .filter(|item| item.pairing.recipient == message.recipient)
            .count()
            >= MAX_PER_DEVICE
    {
        return StatusCode::TOO_MANY_REQUESTS;
    }
    mailbox.push(packet);
    StatusCode::NO_CONTENT
}

async fn inbox(
    State(mailbox): State<Mailbox>,
    Json(proof): Json<InboxProof>,
) -> Result<
    (
        [(header::HeaderName, &'static str); 1],
        Json<Vec<SignedMessage>>,
    ),
    StatusCode,
> {
    let now = chrono::Utc::now().timestamp();
    if !proof.verify(now) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut mailbox = mailbox.lock().await;
    mailbox.retain(|item| item.pairing.expires > now);
    let messages = mailbox
        .iter()
        .filter(|item| item.pairing.recipient == proof.device_id)
        .cloned()
        .collect();
    Ok(([(header::CACHE_CONTROL, "no-store")], Json(messages)))
}

fn server() -> Router {
    Router::new()
        .route("/v1/pairing/deposit", post(deposit))
        .route("/v1/pairing/inbox", post(inbox))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(Mailbox::default())
        .merge(super::super::local_relay::router())
}

/// Serves ephemeral pairing mailboxes. Terminate public HTTPS at a reverse proxy.
pub async fn serve_pairing_relay(addr: SocketAddr) -> Result<(), BoxError> {
    if !addr.ip().is_loopback() {
        return Err("Bind the pairing relay to loopback and expose it through HTTPS.".into());
    }
    let listener = TcpListener::bind(addr).await?;
    println!("Pairing relay listening on {}", listener.local_addr()?);
    axum::serve(listener, server()).await?;
    Ok(())
}

pub(in crate::p2p) fn relay_base(url: &str) -> Result<Url, BoxError> {
    let mut url = Url::parse(url)?;
    let loopback = url.host_str().is_some_and(|host| {
        host.trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    });
    if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("Use an HTTPS pairing relay URL, or HTTP on a loopback IP for testing.".into());
    }
    url.set_path(&format!("{}/", url.path().trim_end_matches('/')));
    Ok(url)
}

impl P2PManager {
    pub(crate) fn start_pairing_relay(
        &self,
        endpoint: &str,
    ) -> Result<tokio::task::JoinHandle<()>, BoxError> {
        let base = relay_base(endpoint)?;
        let deposit = base.join("v1/pairing/deposit")?;
        let inbox = base.join("v1/pairing/inbox")?;
        let client = Client::builder()
            .use_rustls_tls()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()?;
        let manager = self.clone();
        Ok(tokio::spawn(async move {
            let mut sent = HashMap::new();
            let mut received = HashMap::new();
            let mut delay = tokio::time::interval(Duration::from_secs(5));
            delay.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                delay.tick().await;
                let now = chrono::Utc::now().timestamp();
                // Refresh deliveries periodically so an in-memory relay restart does not lose them.
                sent.retain(|_, retry_at| *retry_at > now);
                received.retain(|_, expires| *expires > now);
                let outgoing = {
                    let mut state = manager.pairings.lock().await;
                    state.discard_expired(now);
                    state
                        .outgoing
                        .values()
                        .filter(|request| {
                            request.message.expires - now <= super::REQUEST_LIFETIME_SECS - 5
                        })
                        .map(|request| request.message.clone())
                        .chain(
                            state
                                .incoming
                                .values()
                                .filter(|request| request.decision == Decision::Accepted)
                                .map(|request| manager.pairing_reply(&request.message)),
                        )
                        .filter(|message| !sent.contains_key(&(message.kind, message.nonce)))
                        .take(MAX_PER_DEVICE)
                        .collect::<Vec<_>>()
                };
                let signature = manager
                    .identity
                    .signing_key
                    .sign(InboxProof::challenge(manager.device_id(), now).as_bytes());
                let proof = InboxProof {
                    device_id: manager.device_id().to_owned(),
                    at: now,
                    signature: hex::encode(signature.to_bytes()),
                };

                let submit =
                    stream::iter(outgoing)
                        .map(|message| {
                            let packet = manager.sign_pairing_message(message);
                            let req = client.post(deposit.clone()).json(&packet);
                            async move {
                                if req.send().await.is_ok_and(|response| {
                                    response.status() == StatusCode::NO_CONTENT
                                }) {
                                    let message = packet.pairing;
                                    Some(((message.kind, message.nonce), now + 20))
                                } else {
                                    None
                                }
                            }
                        })
                        .buffer_unordered(8)
                        .collect::<Vec<_>>();
                let (posted, response) = tokio::join!(submit, fetch_inbox(&client, &inbox, &proof));
                sent.extend(posted.into_iter().flatten());
                match response {
                    Ok(packets) => {
                        for packet in packets {
                            let message = &packet.pairing;
                            if !packet.is_valid_for(manager.device_id(), now) {
                                continue;
                            }
                            let key = (message.sender.clone(), message.kind, message.nonce);
                            let expires = message.expires;
                            if let std::collections::hash_map::Entry::Vacant(entry) =
                                received.entry(key)
                            {
                                match manager.handle_pairing_message(packet, None).await {
                                    Ok(()) => {
                                        entry.insert(expires);
                                    }
                                    Err(error) => {
                                        tracing::debug!(%error, "Pairing relay message could not be processed")
                                    }
                                }
                            }
                        }
                    }
                    Err(error) => tracing::debug!(%error, "Pairing relay unavailable"),
                }
            }
        }))
    }
}

async fn fetch_inbox(
    client: &Client,
    url: &Url,
    proof: &InboxProof,
) -> Result<Vec<SignedMessage>, BoxError> {
    let mut response = client
        .post(url.clone())
        .json(proof)
        .send()
        .await?
        .error_for_status()?;
    let mut json = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if json.len() + chunk.len() > MAX_PER_DEVICE * BODY_LIMIT {
            return Err("Pairing relay response is too large".into());
        }
        json.extend_from_slice(&chunk);
    }
    let packets: Vec<SignedMessage> = serde_json::from_slice(&json)?;
    if packets.len() > MAX_PER_DEVICE {
        return Err("Pairing relay inbox contains too many packets".into());
    }
    Ok(packets)
}
