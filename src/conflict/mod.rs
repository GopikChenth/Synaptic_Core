//! Multi-Strategy Conflict Resolution Pipeline.
//!
//! Implements:
//! - Tier 1: Automated 3-Way Semantic Merge for non-overlapping edits.
//! - Tier 2: Non-Polluting Virtual Quarantine for overlapping edits and binary files.
//! - Tier 3: Interactive UI Visual Merge decision executor.

pub mod diff3;
mod reconcile;

use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tracing::{info, warn};

use crate::chunker::Chunker;
use crate::dag::{LcaResult, MerkleDag, RevisionNode};
use crate::engine::deletions::{
    deletion_revision, read_working_file, record_deletion, remove_saved_file,
    restore_without_overwriting,
};
use crate::engine::fs_utils::{atomic_write_file, safe_join};
use crate::storage::{FileRecord, RevisionRecord, StorageEngine};

/// Event sent over WebSocket to UI clients.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConflictDetectedData {
    pub conflict_id: String,
    pub folder_id: String,
    pub relative_path: String,
    pub mime_type: String,
    pub local_version: VersionSummary,
    pub remote_version: VersionSummary,
    pub auto_merge_attempted: bool,
    pub overlapping_lines_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VersionSummary {
    pub author: String,
    pub mtime: i64,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", content = "data")]
pub enum CoreEvent {
    #[serde(rename = "CONFLICT_DETECTED")]
    ConflictDetected(ConflictDetectedData),
    #[serde(rename = "CONFLICT_RESOLVED")]
    ConflictResolved { conflict_id: String, action: String },
    #[serde(rename = "FILE_CHANGED")]
    FileChanged {
        folder_id: String,
        relative_path: String,
        revision: String,
    },
    #[serde(rename = "SYNC_STARTED")]
    SyncStarted { folder_id: String },
    #[serde(rename = "SYNC_COMPLETED")]
    SyncCompleted {
        folder_id: String,
        files_synced: usize,
    },
    #[serde(rename = "PEER_CONNECTED")]
    PeerConnected { peer_id: String, addr: String },
    #[serde(rename = "PEER_DISCONNECTED")]
    PeerDisconnected { peer_id: String },
    #[serde(rename = "FOLDER_SCAN_PROGRESS")]
    FolderScanProgress {
        folder_id: String,
        current_file: String,
        scanned_files: usize,
    },
    #[serde(rename = "DOWNLOAD_PROGRESS")]
    DownloadProgress {
        folder_id: String,
        relative_path: String,
        bytes_transferred: u64,
        total_bytes: u64,
    },
    #[serde(rename = "ITEM_STARTED")]
    ItemStarted {
        folder_id: String,
        relative_path: String,
        action: String,
    },
    #[serde(rename = "ITEM_FINISHED")]
    ItemFinished {
        folder_id: String,
        relative_path: String,
        action: String,
        error: Option<String>,
    },
    #[serde(rename = "DEVICE_PAIRED")]
    DevicePaired { device_id: String, name: String },
    #[serde(rename = "DEVICE_PENDING")]
    DevicePending {
        device_id: String,
        name: String,
        address: String,
    },
    /// A folder's runtime state changed (see the `folder_sync_lifecycle` state machine).
    /// `error` is set when `to` is `"error"`.
    #[serde(rename = "FOLDER_STATE_CHANGED")]
    FolderStateChanged {
        folder_id: String,
        from: String,
        to: String,
        error: Option<String>,
    },
    #[serde(rename = "REMOTE_INDEX_UPDATED")]
    RemoteIndexUpdated {
        device_id: String,
        folder_id: String,
        file_count: usize,
    },
}

/// Action submitted by UI to resolve a quarantined conflict.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResolveAction {
    AcceptLocal,
    AcceptRemote,
    CustomMerge,
    KeepBoth,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResolveRequest {
    pub action: ResolveAction,
    pub merged_content: Option<String>,
}

pub struct ConflictEngine {
    storage: StorageEngine,
    chunker: Chunker,
    event_sender: broadcast::Sender<CoreEvent>,
    device_id: String,
    file_locks: [std::sync::Mutex<()>; 64],
}

impl ConflictEngine {
    pub fn new(
        storage: StorageEngine,
        event_sender: broadcast::Sender<CoreEvent>,
        device_id: String,
    ) -> Self {
        Self {
            storage,
            chunker: Chunker::default(),
            event_sender,
            device_id,
            file_locks: std::array::from_fn(|_| std::sync::Mutex::new(())),
        }
    }

    pub(crate) fn lock_file(
        &self,
        folder_id: &str,
        relative_path: &str,
    ) -> std::sync::MutexGuard<'_, ()> {
        use std::hash::{Hash, Hasher};
        let mut hash = std::collections::hash_map::DefaultHasher::new();
        folder_id.hash(&mut hash);
        relative_path.hash(&mut hash);
        self.file_locks[(hash.finish() as usize) % self.file_locks.len()]
            .lock()
            .unwrap()
    }

    pub fn storage(&self) -> &StorageEngine {
        &self.storage
    }

    /// Chunks payload, persists blocks into CAS, creates RevisionNode, and updates database records.
    pub fn commit_revision(
        &self,
        folder_id: &str,
        relative_path: &str,
        payload: &[u8],
        parent_hashes: Vec<String>,
        mtime_nanos: i64,
    ) -> Result<RevisionNode, Box<dyn std::error::Error + Send + Sync>> {
        let _guard = self
            .storage
            .ingestion
            .read()
            .map_err(|_| "ingestion lock poisoned")?;
        let hashes = self.chunker.ingest(payload, &self.storage)?;
        self.commit_chunks(
            folder_id,
            relative_path,
            payload.len() as u64,
            parent_hashes,
            mtime_nanos,
            &hashes,
        )
    }

    pub(crate) fn commit_chunks(
        &self,
        folder_id: &str,
        relative_path: &str,
        size: u64,
        parent_hashes: Vec<String>,
        mtime_nanos: i64,
        chunk_hashes: &[String],
    ) -> Result<RevisionNode, crate::BoxError> {
        let manifest = Chunker::compute_manifest_hash(chunk_hashes);
        let rev_node = RevisionNode::new(
            parent_hashes.clone(),
            manifest.clone(),
            self.device_id.clone(),
            chrono::Utc::now().timestamp_millis() as u64,
            mtime_nanos,
            size,
        );

        self.storage.insert_revision(
            &RevisionRecord {
                revision_hash: rev_node.revision_hash.clone(),
                parent_1: parent_hashes.first().cloned(),
                parent_2: parent_hashes.get(1).cloned(),
                manifest_hash: manifest,
                author_device: self.device_id.clone(),
                sequence_number: rev_node.sequence_number,
                file_size: rev_node.file_size,
                created_at: mtime_nanos,
            },
            chunk_hashes,
        )?;

        self.storage.upsert_file(&FileRecord {
            folder_id: folder_id.to_string(),
            relative_path: relative_path.to_string(),
            size,
            mtime_nanos,
            current_revision: rev_node.revision_hash.clone(),
            is_deleted: false,
        })?;

        Ok(rev_node)
    }

    /// Determines if a file is text (mergeable via diff3) or binary.
    pub fn is_text_file(path: &str, sample_bytes: &[u8]) -> bool {
        if sample_bytes.contains(&0) || std::str::from_utf8(sample_bytes).is_err() {
            return false;
        }

        // Common text extensions
        let p = Path::new(path);
        if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            let lower = ext.to_lowercase();
            match lower.as_str() {
                "txt" | "md" | "markdown" | "rs" | "kt" | "kts" | "java" | "py" | "js" | "ts"
                | "jsx" | "tsx" | "c" | "cpp" | "h" | "hpp" | "go" | "html" | "css" | "json"
                | "csv" | "xml" | "yaml" | "yml" | "toml" | "sh" | "bash" | "sql" | "ini" => {
                    return true;
                }
                "png" | "jpg" | "jpeg" | "gif" | "webp" | "mp4" | "mkv" | "mp3" | "zip" | "tar"
                | "gz" | "pdf" | "exe" | "so" | "dll" | "db" | "sqlite" => return false,
                _ => {}
            }
        }

        true
    }

    /// Guess MIME type based on extension and content.
    pub fn detect_mime_type(path: &str, sample_bytes: &[u8]) -> String {
        let p = Path::new(path);
        if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            match ext.to_lowercase().as_str() {
                "md" | "markdown" => return "text/markdown".into(),
                "txt" => return "text/plain".into(),
                "json" => return "application/json".into(),
                "csv" => return "text/csv".into(),
                "rs" | "kt" | "java" | "py" | "c" | "cpp" | "go" => return "text/x-code".into(),
                "html" => return "text/html".into(),
                "png" => return "image/png".into(),
                "jpg" | "jpeg" => return "image/jpeg".into(),
                "pdf" => return "application/pdf".into(),
                _ => {}
            }
        }

        if Self::is_text_file(path, sample_bytes) {
            "text/plain".into()
        } else {
            "application/octet-stream".into()
        }
    }

    /// Attempts reconciliation of incoming remote version against local disk file.
    /// Follows the 3-Tier Multi-Strategy Pipeline.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_divergence(
        &self,
        folder_id: &str,
        relative_path: &str,
        base_rev: Option<&str>,
        local_rev: &str,
        remote_rev: &str,
        remote_payload: &[u8],
        remote_author: &str,
        remote_mtime: i64,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let folder = match self.storage.get_folder(folder_id)? {
            Some(f) => f,
            None => return Err(format!("Folder not found: {}", folder_id).into()),
        };

        let full_local_path = safe_join(Path::new(&folder.local_path), relative_path)?;
        let local_payload = read_working_file(&full_local_path)?
            .ok_or("Working file missing during reconciliation")?;
        if local_payload == remote_payload {
            self.join_equal(folder_id, relative_path, local_rev, remote_rev)?;
            return Ok(true);
        }
        let key = serde_json::to_vec(&(folder_id, relative_path, local_rev, remote_rev))?;
        let conflict_id = format!("cnf_{}", blake3::hash(&key).to_hex());
        if self.storage.get_conflict(&conflict_id)?.is_some()
            || self
                .storage
                .already_staged(folder_id, relative_path, local_rev, remote_rev)?
        {
            return Ok(false);
        }

        let policy = folder.parsed_conflict_policy();

        let indexed = self.storage.get_revision(local_rev)?.is_some_and(|rev| {
            rev.manifest_hash == self.chunker.chunk_metadata_only(&local_payload).1
        });
        if indexed && policy == crate::state::ConflictPolicy::Lww {
            let local_meta = fs::metadata(&full_local_path).ok();
            let local_mtime = local_meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);

            let (chosen_payload, chosen_mtime) = if remote_mtime >= local_mtime {
                info!(
                    "LWW policy: accepting newer remote version for {}/{}",
                    folder_id, relative_path
                );
                atomic_write_file(&full_local_path, remote_payload, None, None)?;
                (remote_payload, remote_mtime)
            } else {
                info!(
                    "LWW policy: keeping newer local version for {}/{}",
                    folder_id, relative_path
                );
                (&local_payload[..], local_mtime)
            };

            let rev = self.commit_revision(
                folder_id,
                relative_path,
                chosen_payload,
                vec![local_rev.to_string(), remote_rev.to_string()],
                chosen_mtime,
            )?;

            let _ = self.event_sender.send(CoreEvent::FileChanged {
                folder_id: folder_id.to_string(),
                relative_path: relative_path.to_string(),
                revision: rev.revision_hash,
            });

            return Ok(true);
        }

        let base_payload =
            base_rev.and_then(|revision| self.storage.read_file_from_revision(revision).ok());
        let merge_inputs = base_payload.as_deref().and_then(|base| {
            if !indexed
                || policy != crate::state::ConflictPolicy::ThreeWayAuto
                || !Self::is_text_file(relative_path, base)
                || !Self::is_text_file(relative_path, &local_payload)
                || !Self::is_text_file(relative_path, remote_payload)
            {
                return None;
            }
            Some((
                std::str::from_utf8(base).ok()?,
                std::str::from_utf8(&local_payload).ok()?,
                std::str::from_utf8(remote_payload).ok()?,
            ))
        });
        let auto_merge_attempted = merge_inputs.is_some();
        let mut overlapping_lines = 0;

        if let Some((base_str, local_str, remote_str)) = merge_inputs {
            match diff3::merge3(base_str, local_str, remote_str) {
                diff3::MergeResult::Clean(merged_text) => {
                    info!(
                        "Tier 1 Clean 3-Way Auto-Merge succeeded for {}/{}",
                        folder_id, relative_path
                    );

                    atomic_write_file(&full_local_path, merged_text.as_bytes(), None, None)?;

                    let merge_rev = self.commit_revision(
                        folder_id,
                        relative_path,
                        merged_text.as_bytes(),
                        vec![local_rev.to_string(), remote_rev.to_string()],
                        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
                    )?;

                    let _ = self.event_sender.send(CoreEvent::FileChanged {
                        folder_id: folder_id.to_string(),
                        relative_path: relative_path.to_string(),
                        revision: merge_rev.revision_hash,
                    });

                    return Ok(true);
                }
                diff3::MergeResult::Conflict {
                    overlapping_lines_count,
                    ..
                } => {
                    overlapping_lines = overlapping_lines_count;
                    warn!(
                        "Tier 1 Auto-Merge detected {} overlapping lines in {}/{}",
                        overlapping_lines, folder_id, relative_path
                    );
                }
            }
        }

        // Tier 2: Quarantine & Virtual Staging (Zero Filesystem Pollution)
        // Local working copy is NEVER renamed or overwritten!

        let _staged_path = self.storage.stage_quarantine_conflict(
            &conflict_id,
            folder_id,
            relative_path,
            base_rev,
            local_rev,
            remote_rev,
            remote_payload,
        )?;

        use crate::state::ConflictPolicy;
        let fallback = match policy {
            ConflictPolicy::KeepBoth => Some(ResolveAction::KeepBoth),
            ConflictPolicy::PreferLocal => Some(ResolveAction::AcceptLocal),
            ConflictPolicy::PreferRemote => Some(ResolveAction::AcceptRemote),
            _ => None,
        };
        if let Some(action) = fallback {
            let c = self
                .storage
                .get_conflict(&conflict_id)?
                .ok_or("Missing staged conflict")?;
            if self.storage.pending_versions(folder_id, relative_path)? == 1
                && self.current_pair(&c, &full_local_path)?
            {
                self.resolve_locked(
                    &conflict_id,
                    &ResolveRequest {
                        action,
                        merged_content: None,
                    },
                    true,
                )?;
                return Ok(true);
            }
        }

        let mime = Self::detect_mime_type(relative_path, remote_payload);
        let local_meta = fs::metadata(&full_local_path).ok();
        let local_mtime = local_meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i64)
            .unwrap_or(0);
        let local_size = local_meta
            .map(|m| m.len())
            .unwrap_or(local_payload.len() as u64);

        let event = CoreEvent::ConflictDetected(ConflictDetectedData {
            conflict_id: conflict_id.clone(),
            folder_id: folder_id.to_string(),
            relative_path: relative_path.to_string(),
            mime_type: mime,
            local_version: VersionSummary {
                author: self.device_id.clone(),
                mtime: local_mtime,
                size: local_size,
            },
            remote_version: VersionSummary {
                author: remote_author.to_string(),
                mtime: remote_mtime,
                size: remote_payload.len() as u64,
            },
            auto_merge_attempted,
            overlapping_lines_count: overlapping_lines,
        });

        let _ = self.event_sender.send(event);
        Ok(false)
    }

    pub(crate) fn stage_deletion_conflict(
        &self,
        local: &FileRecord,
        remote: &RevisionNode,
        base: Option<&str>,
        remote_payload: &[u8],
    ) -> Result<(), crate::BoxError> {
        let key = serde_json::to_vec(&(
            &local.folder_id,
            &local.relative_path,
            &local.current_revision,
            &remote.revision_hash,
        ))?;
        let id = format!("cnf_{}", blake3::hash(&key).to_hex());
        if self.storage.get_conflict(&id)?.is_some() {
            return Ok(());
        }
        self.storage.stage_quarantine_conflict(
            &id,
            &local.folder_id,
            &local.relative_path,
            base,
            &local.current_revision,
            &remote.revision_hash,
            remote_payload,
        )?;
        let _ = self
            .event_sender
            .send(CoreEvent::ConflictDetected(ConflictDetectedData {
                conflict_id: id,
                folder_id: local.folder_id.clone(),
                relative_path: local.relative_path.clone(),
                mime_type: Self::detect_mime_type(&local.relative_path, remote_payload),
                local_version: VersionSummary {
                    author: self.device_id.clone(),
                    mtime: local.mtime_nanos,
                    size: local.size,
                },
                remote_version: VersionSummary {
                    author: remote.author_device_id.clone(),
                    mtime: remote.mtime_nanos,
                    size: remote.file_size,
                },
                auto_merge_attempted: false,
                overlapping_lines_count: 0,
            }));
        Ok(())
    }

    pub(crate) fn close_reconciled_deletion_conflicts(
        &self,
        folder: &str,
        path: &str,
        current: &str,
    ) -> Result<(), crate::BoxError> {
        let dag = MerkleDag::new(&self.storage);
        for (id, local, remote) in self.storage.pending_deletion_conflicts(folder, path)? {
            if [&local, &remote].into_iter().all(|parent| {
                matches!(
                    dag.find_lca(current, parent),
                    LcaResult::Identical | LcaResult::FastForwardLocal
                )
            }) {
                self.storage.resolve_conflict(&id)?;
                let _ = self.event_sender.send(CoreEvent::ConflictResolved {
                    conflict_id: id,
                    action: "SYNCED_RESOLUTION".to_owned(),
                });
            }
        }
        Ok(())
    }

    fn resolve_deletion(
        &self,
        conflict: &crate::storage::QuarantineConflict,
        path: &Path,
        req: &ResolveRequest,
        remote_deleted: bool,
        bulk: bool,
    ) -> Result<(), crate::BoxError> {
        let choose_remote = match req.action {
            ResolveAction::AcceptLocal => false,
            ResolveAction::AcceptRemote => true,
            _ => return Err("Choose the file or the deletion for this conflict".into()),
        };
        let folder = &conflict.folder_id;
        let relative = &conflict.relative_path;
        let mut head = self
            .storage
            .get_file(folder, relative)?
            .ok_or("Local revision is unavailable")?;
        let dag = MerkleDag::new(&self.storage);
        let relation = dag.find_lca(&head.current_revision, &conflict.local_revision);
        if !matches!(relation, LcaResult::Identical | LcaResult::FastForwardLocal)
            || head.is_deleted == remote_deleted
            || !matches!(
                dag.find_lca(&head.current_revision, &conflict.remote_revision),
                LcaResult::Diverged { .. }
            )
        {
            return Err("The file changed after this conflict was detected".into());
        }

        let working = read_working_file(path)?;
        if head.is_deleted && working.is_some() {
            return Err("A file already exists at the deleted path".into());
        }
        if !head.is_deleted && working.is_none() {
            return Err("The working file is no longer available".into());
        }
        let choose_deletion = if choose_remote {
            remote_deleted
        } else {
            head.is_deleted
        };
        let revision = if choose_deletion {
            if let Some(bytes) = working.as_deref() {
                if !self
                    .storage
                    .read_file_from_revision(&head.current_revision)
                    .is_ok_and(|saved| saved == bytes)
                {
                    if bulk {
                        return Err("File changed during deletion review".into());
                    }
                    let snapshot = self.commit_revision(
                        folder,
                        relative,
                        bytes,
                        vec![head.current_revision],
                        0,
                    )?;
                    head.current_revision = snapshot.revision_hash;
                }
            }
            let deletion = deletion_revision(
                vec![
                    head.current_revision.clone(),
                    conflict.remote_revision.clone(),
                ],
                &self.device_id,
            );
            if !head.is_deleted {
                self.storage
                    .save_deletion_recovery(&head, &deletion.revision_hash)?;
                remove_saved_file(
                    path,
                    working
                        .as_deref()
                        .ok_or("The working file is unavailable")?,
                )?;
            } else {
                self.storage
                    .carry_deletion_recovery(&head, &deletion.revision_hash)?;
            }
            record_deletion(&self.storage, folder, relative, &deletion)?;
            deletion
        } else {
            let bytes = if choose_remote {
                let bytes = fs::read(&conflict.staged_payload_path)?;
                restore_without_overwriting(path, &bytes)?;
                bytes
            } else {
                working.ok_or("The working file is unavailable")?
            };
            self.commit_revision(
                folder,
                relative,
                &bytes,
                vec![head.current_revision, conflict.remote_revision.clone()],
                chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            )?
        };
        if bulk {
            self.storage
                .resolve_conflict_retaining_payload(&conflict.conflict_id)?;
        } else {
            self.storage.resolve_conflict(&conflict.conflict_id)?;
        }
        let _ = self.event_sender.send(CoreEvent::FileChanged {
            folder_id: folder.clone(),
            relative_path: relative.clone(),
            revision: revision.revision_hash,
        });
        let _ = self.event_sender.send(CoreEvent::ConflictResolved {
            conflict_id: conflict.conflict_id.clone(),
            action: format!("{:?}", req.action),
        });
        Ok(())
    }

    /// Executes user resolution decision (Tier 3).
    pub fn resolve(
        &self,
        conflict_id: &str,
        req: &ResolveRequest,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.resolve_checked(conflict_id, req, None, false)
    }

    pub(crate) fn resolve_checked(
        &self,
        conflict_id: &str,
        req: &ResolveRequest,
        bulk_folder: Option<&str>,
        deletion_group: bool,
    ) -> Result<(), crate::BoxError> {
        let c = self
            .storage
            .get_conflict(conflict_id)?
            .ok_or("Unknown conflict")?;
        let _guard = self.lock_file(&c.folder_id, &c.relative_path);
        if let Some(folder) = bulk_folder {
            if c.folder_id != folder
                || self.storage.pending_versions(folder, &c.relative_path)? != 1
                || (self.storage.is_deletion_revision(&c.local_revision)?
                    || self.storage.is_deletion_revision(&c.remote_revision)?)
                    != deletion_group
            {
                return Err("Review this conflict individually".into());
            }
        }
        self.resolve_locked(conflict_id, req, bulk_folder.is_some())
    }

    fn resolve_locked(
        &self,
        conflict_id: &str,
        req: &ResolveRequest,
        bulk: bool,
    ) -> Result<(), crate::BoxError> {
        let conflict = match self.storage.get_conflict(conflict_id)? {
            Some(c) => c,
            None => return Err(format!("Conflict ID not found: {}", conflict_id).into()),
        };

        // State Machine Transition Guard: Enforces valid lifecycle transitions
        let current_status = conflict.parsed_status();
        if !current_status.can_transition_to(crate::state::ConflictStatus::Resolved) {
            return Err(Box::new(crate::state::StateTransitionError {
                entity: "conflict".to_string(),
                entity_id: conflict_id.to_string(),
                current_state: current_status.as_str().to_string(),
                attempted_transition: crate::state::ConflictStatus::Resolved.as_str().to_string(),
                allowed_transitions: current_status
                    .allowed_transitions()
                    .into_iter()
                    .map(|s| s.as_str().to_string())
                    .collect(),
                available_actions: current_status
                    .available_actions()
                    .into_iter()
                    .map(String::from)
                    .collect(),
                is_terminal: current_status.is_terminal(),
            }));
        }

        let folder = match self.storage.get_folder(&conflict.folder_id)? {
            Some(f) => f,
            None => return Err(format!("Folder not found: {}", conflict.folder_id).into()),
        };

        let local_path = safe_join(Path::new(&folder.local_path), &conflict.relative_path)?;
        let local_deleted = self
            .storage
            .is_deletion_revision(&conflict.local_revision)?;
        let remote_deleted = self
            .storage
            .is_deletion_revision(&conflict.remote_revision)?;
        if local_deleted || remote_deleted {
            crate::engine::fs_utils::verify_folder_marker(
                Path::new(&folder.local_path),
                &folder.marker_name,
            )?;
            if !self.storage.get_conflict(conflict_id)?.is_some_and(|c| {
                c.parsed_status()
                    .can_transition_to(crate::state::ConflictStatus::Resolved)
            }) {
                return Err("This conflict was already handled".into());
            }
            if bulk {
                let head = self
                    .storage
                    .get_file(&conflict.folder_id, &conflict.relative_path)?
                    .ok_or("File missing")?;
                if local_deleted == remote_deleted
                    || head.current_revision != conflict.local_revision
                    || head.is_deleted != local_deleted
                    || (!local_deleted
                        && !self.matches_revision(&local_path, &conflict.local_revision)?)
                    || (!remote_deleted
                        && !self.matches_revision(
                            Path::new(&conflict.staged_payload_path),
                            &conflict.remote_revision,
                        )?)
                {
                    return Err("Deletion changed since review".into());
                }
            }
            return self.resolve_deletion(&conflict, &local_path, req, remote_deleted, bulk);
        }

        if !self.current_pair(&conflict, &local_path)? {
            if !bulk
                && matches!(req.action, ResolveAction::KeepBoth)
                && Path::new(&conflict.staged_payload_path).is_file()
                && local_path.is_file()
            {
                self.storage
                    .resolve_conflict_retaining_payload(conflict_id)?;
                return Ok(());
            }
            return Err(
                "File changed or missing since detection. Review both versions again.".into(),
            );
        }
        match req.action {
            ResolveAction::AcceptLocal | ResolveAction::KeepBoth => {
                let keep_both = matches!(req.action, ResolveAction::KeepBoth);
                if keep_both && !Path::new(&conflict.staged_payload_path).is_file() {
                    return Err("The quarantined remote version is unavailable".into());
                }
                info!(conflict_id, keep_both, "Resolving with the local version");
                let local_meta = fs::metadata(&local_path).ok();
                let mtime_nanos = local_meta
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i64)
                    .unwrap_or_else(|| chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0));

                let local_bytes =
                    read_working_file(&local_path)?.ok_or("Working file disappeared")?;

                let merge_rev = self.commit_revision(
                    &conflict.folder_id,
                    &conflict.relative_path,
                    &local_bytes,
                    vec![
                        conflict.local_revision.clone(),
                        conflict.remote_revision.clone(),
                    ],
                    mtime_nanos,
                )?;

                if keep_both || bulk {
                    self.storage
                        .resolve_conflict_retaining_payload(conflict_id)?;
                } else {
                    self.storage.resolve_conflict(conflict_id)?;
                }

                let _ = self.event_sender.send(CoreEvent::FileChanged {
                    folder_id: conflict.folder_id.clone(),
                    relative_path: conflict.relative_path.clone(),
                    revision: merge_rev.revision_hash,
                });
            }
            ResolveAction::AcceptRemote => {
                info!("Resolving conflict {} with ACCEPT_REMOTE", conflict_id);
                let remote_bytes = fs::read(&conflict.staged_payload_path)?;
                atomic_write_file(&local_path, &remote_bytes, None, None)?;
                let rev = self.commit_revision(
                    &conflict.folder_id,
                    &conflict.relative_path,
                    &remote_bytes,
                    vec![
                        conflict.local_revision.clone(),
                        conflict.remote_revision.clone(),
                    ],
                    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
                )?;
                if bulk {
                    self.storage
                        .resolve_conflict_retaining_payload(conflict_id)?;
                } else {
                    self.storage.resolve_conflict(conflict_id)?;
                }
                let _ = self.event_sender.send(CoreEvent::FileChanged {
                    folder_id: conflict.folder_id.clone(),
                    relative_path: conflict.relative_path.clone(),
                    revision: rev.revision_hash,
                });
            }
            ResolveAction::CustomMerge => {
                info!("Resolving conflict {} with CUSTOM_MERGE", conflict_id);
                let content = req
                    .merged_content
                    .as_ref()
                    .ok_or("merged_content required for CUSTOM_MERGE")?;

                atomic_write_file(&local_path, content.as_bytes(), None, None)?;

                let merge_rev = self.commit_revision(
                    &conflict.folder_id,
                    &conflict.relative_path,
                    content.as_bytes(),
                    vec![
                        conflict.local_revision.clone(),
                        conflict.remote_revision.clone(),
                    ],
                    chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
                )?;

                self.storage.resolve_conflict(conflict_id)?;

                let _ = self.event_sender.send(CoreEvent::FileChanged {
                    folder_id: conflict.folder_id.clone(),
                    relative_path: conflict.relative_path.clone(),
                    revision: merge_rev.revision_hash,
                });
            }
        }

        let _ = self.event_sender.send(CoreEvent::ConflictResolved {
            conflict_id: conflict_id.to_string(),
            action: format!("{:?}", req.action),
        });

        Ok(())
    }

    /// Ignores or dismisses a quarantined conflict.
    pub fn ignore(
        &self,
        conflict_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let conflict = match self.storage.get_conflict(conflict_id)? {
            Some(c) => c,
            None => return Err(format!("Conflict ID not found: {}", conflict_id).into()),
        };

        let current_status = conflict.parsed_status();
        if !current_status.can_transition_to(crate::state::ConflictStatus::Ignored) {
            return Err(Box::new(crate::state::StateTransitionError {
                entity: "conflict".to_string(),
                entity_id: conflict_id.to_string(),
                current_state: current_status.as_str().to_string(),
                attempted_transition: crate::state::ConflictStatus::Ignored.as_str().to_string(),
                allowed_transitions: current_status
                    .allowed_transitions()
                    .into_iter()
                    .map(|s| s.as_str().to_string())
                    .collect(),
                available_actions: current_status
                    .available_actions()
                    .into_iter()
                    .map(String::from)
                    .collect(),
                is_terminal: current_status.is_terminal(),
            }));
        }

        self.storage.ignore_conflict(conflict_id)?;
        Ok(())
    }

    /// Reopens an ignored conflict back to PENDING.
    pub fn reopen(
        &self,
        conflict_id: &str,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let conflict = match self.storage.get_conflict(conflict_id)? {
            Some(c) => c,
            None => return Err(format!("Conflict ID not found: {}", conflict_id).into()),
        };

        let current_status = conflict.parsed_status();
        if !current_status.can_transition_to(crate::state::ConflictStatus::Pending) {
            return Err(Box::new(crate::state::StateTransitionError {
                entity: "conflict".to_string(),
                entity_id: conflict_id.to_string(),
                current_state: current_status.as_str().to_string(),
                attempted_transition: crate::state::ConflictStatus::Pending.as_str().to_string(),
                allowed_transitions: current_status
                    .allowed_transitions()
                    .into_iter()
                    .map(|s| s.as_str().to_string())
                    .collect(),
                available_actions: current_status
                    .available_actions()
                    .into_iter()
                    .map(String::from)
                    .collect(),
                is_terminal: current_status.is_terminal(),
            }));
        }

        self.storage.reopen_conflict(conflict_id)?;
        Ok(())
    }
}
