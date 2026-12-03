use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{stream, StreamExt};

use super::{P2PManager, P2PMessage};
use crate::BoxError;

const MAX_OFFER_BYTES: usize = 256;

impl P2PManager {
    async fn folder_peer_route(&self, peer: &str) -> Option<SocketAddr> {
        let ttl = self.sync_engine.peer_presence().ttl();
        if let Some((address, _)) = self
            .relay_peers
            .lock()
            .await
            .get(peer)
            .filter(|(_, seen)| seen.elapsed() < ttl)
        {
            return Some(*address);
        }
        self.peers
            .lock()
            .await
            .get(peer)
            .filter(|route| route.last_seen.elapsed() < ttl)
            .map(|route| route.addr)
    }

    pub(crate) fn start_folder_offers(&self) -> tokio::task::JoinHandle<()> {
        let manager = self.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                if let Err(error) = manager.announce_folder_offers().await {
                    tracing::debug!(%error, "Could not announce folder shares");
                }
            }
        })
    }

    async fn announce_folder_offers(&self) -> Result<(), BoxError> {
        let storage = self.sync_engine.storage();
        let devices = storage.list_devices()?;
        let shares = storage.list_outgoing_folder_shares()?;
        let share_index = &shares;

        stream::iter(
            devices
                .into_iter()
                .filter(|device| device.is_trusted && !device.is_paused),
        )
        .for_each_concurrent(8, |device| async move {
            let Some(address) = self.folder_peer_route(&device.device_id).await else {
                return;
            };
            let folder_ids = share_index
                .iter()
                .filter(|(_, peer)| peer == &device.device_id)
                .map(|(id, _)| id.clone())
                .collect();
            let _ = tokio::time::timeout(Duration::from_secs(4), async {
                let (_endpoint, conn) = self.connect_peer(&device.device_id, address, true).await?;
                let reply =
                    Self::send_on_connection(&conn, &P2PMessage::FolderShares { folder_ids }).await;
                conn.close(0u32.into(), b"folder shares sent");
                reply
            })
            .await;
        })
        .await;
        Ok(())
    }

    pub(super) fn receive_folder_offers(&self, peer: &str, ids: &[String]) -> Result<(), BoxError> {
        let storage = self.sync_engine.storage();
        if !storage
            .get_device(peer)?
            .is_some_and(|device| device.is_trusted && !device.is_paused)
        {
            return Err("Folder offers require an active paired device".into());
        }
        if ids
            .iter()
            .any(|id| id.is_empty() || id.len() > MAX_OFFER_BYTES)
        {
            return Err("Invalid folder ID in offer".into());
        }
        storage.replace_pending_folder_offers(peer, ids)?;
        Ok(())
    }

    pub(crate) async fn sync_accepted_folder(&self, peer: &str, folder: &str) {
        if let Some(address) = self.folder_peer_route(peer).await {
            if let Err(error) = self.sync_folder_from_peer(peer, address, folder).await {
                tracing::debug!(%error, "Initial sync of accepted folder failed");
            }
        }
    }
}
