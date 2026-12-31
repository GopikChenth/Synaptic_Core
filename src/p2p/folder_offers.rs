use std::net::SocketAddr;
use std::time::Duration;

use futures_util::{stream, StreamExt};

use super::{P2PManager, P2PMessage};
use crate::BoxError;

const MAX_OFFER_BYTES: usize = 256;

impl P2PManager {
    pub(super) async fn folder_peer_route(&self, peer: &str) -> Option<SocketAddr> {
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

        stream::iter(
            devices
                .into_iter()
                .filter(|device| device.is_trusted && !device.is_paused),
        )
        .for_each_concurrent(8, |device| async move {
            let Some(address) = self.folder_peer_route(&device.device_id).await else {
                return;
            };
            let result = tokio::time::timeout(Duration::from_secs(12), async {
                let (_endpoint, conn) = self.connect_peer(&device.device_id, address, true).await?;
                let _session = self.track_connection(&device.device_id, &conn)?;
                let message = self.share_message(&device.device_id)?;
                match Self::send_on_connection(&conn, &message).await? {
                    Some(P2PMessage::FolderShares(snapshot)) => {
                        self.receive_folder_offers(&device.device_id, &snapshot)?;
                    }
                    Some(P2PMessage::FolderSharesAck) => {} // older peer
                    _ => return Err("Missing folder share acknowledgement".into()),
                }
                self.replay_deletions(&conn, &device.device_id).await?;
                conn.close(0u32.into(), b"folder updates sent");
                Ok::<(), BoxError>(())
            })
            .await;
            match result {
                Ok(Ok(())) => {}
                Ok(Err(error)) => tracing::debug!(%error, "Folder exchange failed"),
                Err(_) => tracing::debug!("Folder exchange timed out"),
            }
        })
        .await;
        Ok(())
    }

    async fn replay_deletions(&self, conn: &quinn::Connection, peer: &str) -> Result<(), BoxError> {
        let storage = self.sync_engine.storage();
        for file in storage.pending_deletions(peer)? {
            if !storage
                .get_folder(&file.folder_id)?
                .is_some_and(|folder| !folder.is_paused && folder.parsed_sync_mode().can_send())
            {
                continue;
            }
            let Some(revision) = self.sync_engine.current_deletion(&file)? else {
                continue;
            };
            let ancestors = self.revision_history(&revision.parent_hashes)?;
            let revision_hash = revision.revision_hash.clone();
            let notice = P2PMessage::DeletionNotice {
                folder_id: file.folder_id.clone(),
                relative_path: file.relative_path.clone(),
                revision,
                ancestors,
            };
            let acknowledged = matches!(
                tokio::time::timeout(Duration::from_secs(2), Self::send_on_connection(conn, &notice)).await,
                Ok(Ok(Some(P2PMessage::DeletionAck { revision_hash: ack }))) if ack == revision_hash
            );
            storage.record_deletion_delivery(peer, &file, &revision_hash, acknowledged)?;
        }
        Ok(())
    }

    pub(super) fn share_message(&self, peer: &str) -> Result<P2PMessage, BoxError> {
        let mut snapshot = self.sync_engine.storage().folder_snapshot(peer)?;
        snapshot.exchange = true;
        Ok(P2PMessage::FolderShares(snapshot))
    }

    pub(super) fn receive_folder_offers(
        &self,
        peer: &str,
        snapshot: &crate::storage::FolderSnapshot,
    ) -> Result<(), BoxError> {
        let ids = &snapshot.folder_ids;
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
        for id in storage.replace_pending_folder_offers(peer, snapshot)? {
            self.watchers.lock().unwrap().remove(&id);
            self.sync_engine.forget_folder_state(&id);
        }
        Ok(())
    }

    // File notices sent while a peer was paused or disconnected are not queued.
    // Pull its current index once the route is usable again.
    pub(crate) fn catch_up_peer(&self, peer: String) {
        let manager = self.clone();
        tokio::spawn(async move {
            for delay in [1, 5, 15] {
                tokio::time::sleep(Duration::from_secs(delay)).await;
                let Some(address) = manager.folder_peer_route(&peer).await else {
                    continue;
                };
                let storage = manager.sync_engine.storage();
                if !matches!(storage.get_device(&peer), Ok(Some(d)) if d.is_trusted && !d.is_paused)
                {
                    return;
                }
                let Ok(folders) = storage.list_folders() else {
                    continue;
                };
                let mut complete = true;
                for folder in folders {
                    let id = &folder.folder_id;
                    if folder.is_paused
                        || !folder.parsed_sync_mode().can_receive()
                        || !storage
                            .list_folder_devices(id)
                            .is_ok_and(|ids| ids.contains(&peer))
                    {
                        continue;
                    }
                    if let Err(error) = manager.sync_folder_from_peer(&peer, address, id).await {
                        tracing::debug!(%error, "Could not refresh shared folder after reconnect");
                        complete = false;
                    }
                }
                if complete {
                    return;
                }
            }
        });
    }

    pub(crate) async fn sync_accepted_folder(&self, peer: &str, folder: &str) {
        if let Some(address) = self.folder_peer_route(peer).await {
            if let Err(error) = self.sync_folder_from_peer(peer, address, folder).await {
                tracing::debug!(%error, "Initial sync of accepted folder failed");
            }
        }
    }
}
