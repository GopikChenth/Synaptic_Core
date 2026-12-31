use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::Path;

use super::{CoreEvent, FileRecord, LcaResult, MerkleDag, RevisionNode, StorageEngine, SyncEngine};
use crate::dag::DELETION_MANIFEST;
use crate::engine::fs_utils::{safe_join, sanitize_relative_path, verify_folder_marker};
use crate::BoxError;

pub(crate) fn deletion_revision(parents: Vec<String>, author: &str) -> RevisionNode {
    let now = chrono::Utc::now();
    RevisionNode::new(
        parents,
        DELETION_MANIFEST.to_owned(),
        author.to_owned(),
        now.timestamp_millis() as u64,
        now.timestamp_nanos_opt().unwrap_or(0),
        0,
    )
}

pub(crate) fn legacy_deletion(parent: String) -> RevisionNode {
    RevisionNode::new(
        vec![parent],
        DELETION_MANIFEST.to_owned(),
        "synapse-legacy-deletion".to_owned(),
        0,
        0,
        0,
    )
}

pub(crate) fn record_deletion(
    storage: &StorageEngine,
    folder: &str,
    path: &str,
    deletion: &RevisionNode,
) -> Result<(), BoxError> {
    storage.insert_revision(&deletion.record(), &[])?;
    storage.upsert_file(&FileRecord {
        folder_id: folder.to_owned(),
        relative_path: path.to_owned(),
        size: 0,
        mtime_nanos: deletion.mtime_nanos,
        current_revision: deletion.revision_hash.clone(),
        is_deleted: true,
    })?;
    Ok(())
}

pub(crate) fn read_working_file(path: &Path) -> Result<Option<Vec<u8>>, BoxError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(Some(fs::read(path)?)),
        Ok(_) => Err("The path is occupied by a non-regular file".into()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn remove_saved_file(path: &Path, saved: &[u8]) -> Result<(), BoxError> {
    if let Some(current) = read_working_file(path)? {
        if current != saved {
            return Err("The file changed while its recovery copy was being saved".into());
        }
        fs::remove_file(path)?;
    }
    Ok(())
}

pub(crate) fn restore_without_overwriting(path: &Path, bytes: &[u8]) -> Result<(), BoxError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

impl SyncEngine {
    fn publish_file_change(&self, folder: &str, path: &str, revision: String) {
        let _ = self.event_sender.send(CoreEvent::FileChanged {
            folder_id: folder.to_owned(),
            relative_path: path.to_owned(),
            revision,
        });
    }

    pub(crate) fn normalize_deleted_head(
        &self,
        file: Option<FileRecord>,
    ) -> Result<Option<FileRecord>, BoxError> {
        let Some(file) = file else {
            return Ok(None);
        };
        if !file.is_deleted || self.storage.is_deletion_revision(&file.current_revision)? {
            return Ok(Some(file));
        }
        let deletion = legacy_deletion(file.current_revision);
        record_deletion(
            &self.storage,
            &file.folder_id,
            &file.relative_path,
            &deletion,
        )?;
        Ok(self
            .storage
            .get_file(&file.folder_id, &file.relative_path)?)
    }

    pub(crate) fn current_deletion(
        &self,
        file: &FileRecord,
    ) -> Result<Option<RevisionNode>, BoxError> {
        let _guard = self
            .conflict_engine
            .lock_file(&file.folder_id, &file.relative_path);
        let current = self
            .storage
            .get_file(&file.folder_id, &file.relative_path)?;
        let Some(current) = current
            .filter(|head| head.is_deleted && head.current_revision == file.current_revision)
        else {
            return Ok(None);
        };
        let head = self
            .normalize_deleted_head(Some(current))?
            .expect("current record exists");
        Ok(self
            .storage
            .get_revision(&head.current_revision)?
            .as_ref()
            .map(RevisionNode::from_record))
    }

    pub fn mark_local_deleted(
        &self,
        folder_id: &str,
        relative_path: &str,
    ) -> Result<bool, BoxError> {
        let folder = self
            .storage
            .get_folder(folder_id)?
            .ok_or("Folder is unavailable")?;
        if folder.is_paused || !folder.parsed_sync_mode().can_send() {
            return Ok(false);
        }
        let root = Path::new(&folder.local_path);
        let path = safe_join(root, relative_path)?;
        verify_folder_marker(root, &folder.marker_name)?;
        let relative_path = sanitize_relative_path(relative_path);
        let _guard = self.conflict_engine.lock_file(folder_id, &relative_path);
        self.record_local_deletion(folder_id, &relative_path, &path, true)
    }

    pub(super) fn record_missing_file(
        &self,
        folder_id: &str,
        relative_path: &str,
        path: &Path,
    ) -> Result<(), BoxError> {
        let relative_path = sanitize_relative_path(relative_path);
        let Some(folder) = self.storage.get_folder(folder_id)? else {
            return Ok(());
        };
        if folder.is_paused || !folder.parsed_sync_mode().can_send() {
            return Ok(());
        }
        let _guard = self.conflict_engine.lock_file(folder_id, &relative_path);
        if !relative_path.is_empty() && !path.try_exists()? {
            verify_folder_marker(Path::new(&folder.local_path), &folder.marker_name)?;
            self.record_local_deletion(folder_id, &relative_path, path, false)?;
        }
        Ok(())
    }

    pub(super) fn record_local_deletion(
        &self,
        folder: &str,
        relative: &str,
        path: &Path,
        remove: bool,
    ) -> Result<bool, BoxError> {
        let Some(mut head) = self
            .storage
            .get_file(folder, relative)?
            .filter(|f| !f.is_deleted)
        else {
            return Ok(false);
        };
        let working = if remove {
            read_working_file(path)?
        } else {
            None
        };
        if let Some(bytes) = working.as_deref() {
            head = self.snapshot_working_file(folder, relative, Some(head), bytes)?;
        }
        let deletion = deletion_revision(vec![head.current_revision.clone()], &self.device_id);
        if working.is_some() || self.storage.revision_available(&head.current_revision)? {
            self.storage
                .save_deletion_recovery(&head, &deletion.revision_hash)?;
        }
        if let Some(bytes) = working {
            remove_saved_file(path, &bytes)?;
        }
        record_deletion(&self.storage, folder, relative, &deletion)?;
        self.publish_file_change(folder, relative, deletion.revision_hash);
        Ok(true)
    }

    pub(super) fn snapshot_working_file(
        &self,
        folder: &str,
        relative: &str,
        known: Option<FileRecord>,
        bytes: &[u8],
    ) -> Result<FileRecord, BoxError> {
        if let Some(head) = &known {
            if !head.is_deleted
                && self
                    .storage
                    .read_file_from_revision(&head.current_revision)
                    .is_ok_and(|saved| saved == bytes)
            {
                return Ok(head.clone());
            }
        }
        let parents = known
            .into_iter()
            .map(|head| head.current_revision)
            .collect();
        let revision = self
            .conflict_engine
            .commit_revision(folder, relative, bytes, parents, 0)?;
        self.publish_file_change(folder, relative, revision.revision_hash.clone());
        Ok(FileRecord {
            folder_id: folder.to_owned(),
            relative_path: relative.to_owned(),
            size: revision.file_size,
            mtime_nanos: 0,
            current_revision: revision.revision_hash,
            is_deleted: false,
        })
    }

    pub(crate) fn reconcile_deletion(
        &self,
        folder_id: &str,
        relative: &str,
        deletion: &RevisionNode,
    ) -> Result<(), BoxError> {
        if deletion.manifest_hash != DELETION_MANIFEST
            || deletion.file_size != 0
            || !(1..=2).contains(&deletion.parent_hashes.len())
            || deletion.revision_hash
                != RevisionNode::compute_hash(
                    &deletion.parent_hashes,
                    DELETION_MANIFEST,
                    &deletion.author_device_id,
                    deletion.sequence_number,
                )
        {
            return Err("Invalid deletion revision".into());
        }
        let folder = self
            .storage
            .get_folder(folder_id)?
            .ok_or("Folder is unavailable")?;
        if folder.is_paused {
            return Err("Folder is paused".into());
        }
        if !folder.parsed_sync_mode().can_receive() {
            return Ok(());
        }
        let root = Path::new(&folder.local_path);
        let path = safe_join(root, relative)?;
        verify_folder_marker(root, &folder.marker_name)?;
        let relative = sanitize_relative_path(relative);
        if relative == folder.marker_name
            || relative == ".stfolder"
            || self
                .get_folder_ignore_engine(folder_id, root)
                .is_ignored(&relative, false)
        {
            return Ok(());
        }
        let _guard = self.conflict_engine.lock_file(folder_id, &relative);
        self.storage.insert_revision(&deletion.record(), &[])?;
        let old = self.normalize_deleted_head(self.storage.get_file(folder_id, &relative)?)?;
        let working = read_working_file(&path)?;
        let head = match working.as_deref() {
            Some(bytes) => Some(self.snapshot_working_file(folder_id, &relative, old, bytes)?),
            None => old,
        };
        let relation = head.as_ref().map(|local| {
            MerkleDag::new(&self.storage).find_lca(&local.current_revision, &deletion.revision_hash)
        });
        match relation {
            Some(LcaResult::Identical | LcaResult::FastForwardLocal) => return Ok(()),
            Some(LcaResult::Diverged { base_revision }) => {
                let head = head.as_ref().expect("relation requires a head");
                if !head.is_deleted {
                    self.conflict_engine.stage_deletion_conflict(
                        head,
                        deletion,
                        base_revision.as_deref(),
                        &[],
                    )?;
                }
                return Ok(());
            }
            _ => {}
        }
        if let Some(head) = &head {
            if head.is_deleted {
                self.storage
                    .carry_deletion_recovery(head, &deletion.revision_hash)?;
            } else if working.is_some()
                || self.storage.revision_available(&head.current_revision)?
            {
                self.storage
                    .save_deletion_recovery(head, &deletion.revision_hash)?;
            }
        }
        if let Some(bytes) = working {
            remove_saved_file(&path, &bytes)?;
        }
        record_deletion(&self.storage, folder_id, &relative, deletion)?;
        self.conflict_engine.close_reconciled_deletion_conflicts(
            folder_id,
            &relative,
            &deletion.revision_hash,
        )?;
        Ok(())
    }

    pub fn undo_deletion(&self, id: &str) -> Result<(), BoxError> {
        let recovery = self
            .storage
            .get_deletion_recovery(id)?
            .ok_or("Deletion recovery is no longer available")?;
        let _guard = self
            .conflict_engine
            .lock_file(&recovery.folder_id, &recovery.relative_path);
        let recovery = self
            .storage
            .get_deletion_recovery(id)?
            .ok_or("Deletion recovery is no longer available")?;
        let folder = self
            .storage
            .get_folder(&recovery.folder_id)?
            .ok_or("Folder is unavailable")?;
        let root = Path::new(&folder.local_path);
        let path = safe_join(root, &recovery.relative_path)?;
        verify_folder_marker(root, &folder.marker_name)?;
        let bytes = self
            .storage
            .read_file_from_revision(&recovery.saved_revision)?;
        restore_without_overwriting(&path, &bytes)?;
        let revision = self.conflict_engine.commit_revision(
            &recovery.folder_id,
            &recovery.relative_path,
            &bytes,
            vec![recovery.deletion_revision],
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
        )?;
        self.publish_file_change(
            &recovery.folder_id,
            &recovery.relative_path,
            revision.revision_hash,
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conflict::{ConflictEngine, ResolveAction, ResolveRequest};
    use crate::engine::fs_utils::ensure_folder_marker;
    use crate::storage::FolderRecord;
    use std::sync::Arc;

    #[test]
    fn full_scan_detects_preserved_timestamps_and_reports_failed_deletions() {
        let home = std::env::temp_dir().join(format!("scan-{}", uuid::Uuid::new_v4()));
        let root = home.join("share");
        {
            let storage = StorageEngine::new(&home).unwrap();
            let folder = FolderRecord::new("test", root.to_string_lossy());
            ensure_folder_marker(&root, &folder.marker_name).unwrap();
            storage.add_folder(&folder).unwrap();
            let (events, _) = tokio::sync::broadcast::channel(32);
            let conflicts = Arc::new(ConflictEngine::new(
                storage.clone(),
                events.clone(),
                "local".into(),
            ));
            let engine = SyncEngine::new(storage.clone(), conflicts, events, "local".into());
            let path = root.join("large.bin");
            let mut data: Vec<u8> = (0..5_000_000u32)
                .map(|i| i.wrapping_mul(2654435761).rotate_left(9) as u8)
                .collect();
            fs::write(&path, &data).unwrap();
            let stamp =
                filetime::FileTime::from_last_modification_time(&fs::metadata(&path).unwrap());
            assert_eq!(engine.index_folder("test").unwrap(), 1);
            data[4_500_000] ^= 1;
            fs::write(&path, &data).unwrap();
            filetime::set_file_mtime(&path, stamp).unwrap();
            assert_eq!(engine.index_folder("test").unwrap(), 1);
            assert_eq!(engine.index_folder("test").unwrap(), 0);
            let head = storage
                .get_file("test", "large.bin")
                .unwrap()
                .unwrap()
                .current_revision;
            assert_eq!(storage.read_file_from_revision(&head).unwrap(), data);
            assert_eq!(
                storage.get_revision(&head).unwrap().unwrap().manifest_hash,
                engine.chunker.chunk_metadata_only(&data).1
            );

            let db = rusqlite::Connection::open(home.join("synapse_metadata.db")).unwrap();
            db.execute_batch("CREATE TRIGGER fail_delete BEFORE UPDATE ON files WHEN NEW.is_deleted=1 BEGIN SELECT RAISE(ABORT,'test write failure'); END;").unwrap();
            fs::remove_file(path).unwrap();
            assert!(engine.index_folder("test").is_err());
            assert_eq!(
                engine.get_folder_state("test"),
                crate::state::FolderSyncState::Error
            );
            db.execute_batch("DROP TRIGGER fail_delete").unwrap();
            engine.index_folder("test").unwrap();
            engine.index_folder("test").unwrap();
            assert!(
                storage
                    .get_file("test", "large.bin")
                    .unwrap()
                    .unwrap()
                    .is_deleted
            );
            assert_eq!(storage.list_deletion_recoveries().unwrap().len(), 1);
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn deletion_conflict_preserves_unindexed_edits_and_undo_never_overwrites() {
        let home =
            std::env::temp_dir().join(format!("synapse-deletion-test-{}", uuid::Uuid::new_v4()));
        let root = home.join("share");
        {
            let storage = StorageEngine::new(&home).unwrap();
            let folder = FolderRecord::new("test", root.to_string_lossy());
            ensure_folder_marker(&root, &folder.marker_name).unwrap();
            storage.add_folder(&folder).unwrap();
            let (events, _) = tokio::sync::broadcast::channel(32);
            let conflicts = Arc::new(ConflictEngine::new(
                storage.clone(),
                events.clone(),
                "receiver".into(),
            ));
            let engine = SyncEngine::new(
                storage.clone(),
                conflicts.clone(),
                events,
                "receiver".into(),
            );
            let path = root.join("notes.txt");
            fs::write(&path, b"common version").unwrap();
            engine.index_folder("test").unwrap();

            let base = storage.get_file("test", "notes.txt").unwrap().unwrap();
            let remote = deletion_revision(vec![base.current_revision], "sender");
            fs::write(&path, b"unindexed edit").unwrap();
            for _ in 0..2 {
                engine
                    .reconcile_deletion("test", "notes.txt", &remote)
                    .unwrap();
            }
            assert_eq!(fs::read(&path).unwrap(), b"unindexed edit");
            let pending = storage.list_pending_conflicts().unwrap();
            assert_eq!(pending.len(), 1);
            let action = ResolveRequest {
                action: ResolveAction::AcceptRemote,
                merged_content: None,
            };
            let id = &pending[0].conflict_id;
            storage.ignore_conflict(id).unwrap();
            storage
                .stage_quarantine_conflict(
                    "older-prompt",
                    "test",
                    "notes.txt",
                    None,
                    &remote.parent_hashes[0],
                    &pending[0].remote_revision,
                    b"",
                )
                .unwrap();
            assert_eq!(conflicts.reconcile_pending().unwrap(), 1);
            assert!(storage.list_pending_conflicts().unwrap().is_empty());
            storage.reopen_conflict(id).unwrap();
            assert!(conflicts
                .resolve_checked(id, &action, Some("test"), false)
                .is_err());
            assert!(conflicts
                .resolve_checked(id, &action, Some("other"), true)
                .is_err());
            fs::write(&path, b"later edit").unwrap();
            assert!(conflicts
                .resolve_checked(id, &action, Some("test"), true)
                .is_err());
            assert_eq!(fs::read(&path).unwrap(), b"later edit");
            fs::write(&path, b"unindexed edit").unwrap();
            storage
                .stage_quarantine_conflict(
                    "old-copy",
                    "test",
                    "notes.txt",
                    None,
                    &pending[0].local_revision,
                    &pending[0].remote_revision,
                    b"",
                )
                .unwrap();
            assert!(conflicts
                .resolve_checked(id, &action, Some("test"), true)
                .is_err());
            assert_eq!(conflicts.reconcile_pending().unwrap(), 1);
            let current = storage.list_pending_conflicts().unwrap();
            assert_eq!(current.len(), 1);
            conflicts
                .resolve_checked(&current[0].conflict_id, &action, Some("test"), true)
                .unwrap();
            assert!(!path.exists());

            let recovery = storage.list_deletion_recoveries().unwrap().pop().unwrap();
            fs::write(&path, b"new file at the same path").unwrap();
            assert!(engine.undo_deletion(&recovery.id).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"new file at the same path");
            fs::remove_file(&path).unwrap();
            engine.undo_deletion(&recovery.id).unwrap();
            engine
                .reconcile_deletion("test", "notes.txt", &remote)
                .unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"unindexed edit");
            assert!(storage.list_pending_conflicts().unwrap().is_empty());
            assert!(storage.list_deletion_recoveries().unwrap().is_empty());

            // The remote edit now arrives before the watcher reports a local deletion.
            let current = storage.get_file("test", "notes.txt").unwrap().unwrap();
            let remote_bytes = b"edit from sender";
            let (chunks, manifest) = engine.chunker.chunk_metadata_only(remote_bytes);
            let remote_edit = RevisionNode::new(
                vec![current.current_revision],
                manifest,
                "sender".to_owned(),
                42,
                0,
                remote_bytes.len() as u64,
            );
            let hashes: Vec<_> = chunks.into_iter().map(|chunk| chunk.chunk_hash).collect();
            fs::remove_file(&path).unwrap();
            engine
                .reconcile_remote_revision("test", "notes.txt", &remote_edit, &hashes, remote_bytes)
                .unwrap();
            assert!(!path.exists());
            let incoming = storage.list_pending_conflicts().unwrap().pop().unwrap();
            assert!(storage
                .is_deletion_revision(&incoming.local_revision)
                .unwrap());
            conflicts
                .resolve(
                    &incoming.conflict_id,
                    &ResolveRequest {
                        action: ResolveAction::AcceptRemote,
                        merged_content: None,
                    },
                )
                .unwrap();
            assert_eq!(fs::read(&path).unwrap(), remote_bytes);
        }
        fs::remove_dir_all(home).unwrap();
    }
}
