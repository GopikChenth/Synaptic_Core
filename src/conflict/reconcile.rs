use super::*;
use crate::storage::QuarantineConflict;
use std::io::Read;

impl ConflictEngine {
    // Verify against the actual file, not just the last index or its timestamp.
    pub(super) fn matches_revision(&self, path: &Path, id: &str) -> Result<bool, crate::BoxError> {
        let Some(rev) = self.storage.get_revision(id)? else {
            return Ok(false);
        };
        if rev.manifest_hash == crate::dag::DELETION_MANIFEST || !path.try_exists()? {
            return Ok(false);
        }
        let meta = fs::symlink_metadata(path)?;
        if !meta.is_file() || meta.len() != rev.file_size {
            return Ok(false);
        }
        let hashes = self.storage.get_revision_chunks(id)?;
        if Chunker::compute_manifest_hash(&hashes) != rev.manifest_hash {
            return Ok(false);
        }
        let mut file = fs::File::open(path)?;
        for hash in hashes {
            let Some(mut buf) = self.storage.get_chunk(&hash)? else {
                return Ok(false);
            };
            file.read_exact(&mut buf)?;
            if Chunker::hash_block(&buf) != hash {
                return Ok(false);
            }
        }
        Ok(file.read(&mut [0u8])? == 0)
    }

    pub(super) fn current_pair(
        &self,
        c: &QuarantineConflict,
        path: &Path,
    ) -> Result<bool, crate::BoxError> {
        Ok(self
            .storage
            .get_file(&c.folder_id, &c.relative_path)?
            .is_some_and(|head| !head.is_deleted && head.current_revision == c.local_revision)
            && self.matches_revision(path, &c.local_revision)?
            && self.matches_revision(Path::new(&c.staged_payload_path), &c.remote_revision)?)
    }

    // Equal branches need one deterministic head. Two peers independently assigning
    // their own author and clock here would produce two more divergent revisions.
    pub(super) fn join_equal(
        &self,
        folder: &str,
        path: &str,
        local: &str,
        remote: &str,
    ) -> Result<(), crate::BoxError> {
        let other = self
            .storage
            .get_revision(remote)?
            .ok_or("Missing incoming revision")?;
        let mut parents = vec![local.to_owned(), remote.to_owned()];
        parents.sort();
        let timestamp = other.created_at.max(
            self.storage
                .get_revision(local)?
                .ok_or("Missing local revision")?
                .created_at,
        );
        let node = RevisionNode::new(
            parents,
            other.manifest_hash,
            "synapse-equal-v1".into(),
            0,
            timestamp,
            other.file_size,
        );
        let chunks = self.storage.get_revision_chunks(remote)?;
        self.storage.insert_revision(&node.record(), &chunks)?;
        self.storage.upsert_file(&FileRecord {
            folder_id: folder.into(),
            relative_path: path.into(),
            size: node.file_size,
            mtime_nanos: timestamp,
            current_revision: node.revision_hash.clone(),
            is_deleted: false,
        })?;
        let _ = self.event_sender.send(CoreEvent::FileChanged {
            folder_id: folder.into(),
            relative_path: path.into(),
            revision: node.revision_hash,
        });
        Ok(())
    }

    // Old versions used random IDs even for retransmissions. Retire only
    // verified redundant records. Never remove their saved bytes or edit a file.
    pub fn reconcile_pending(&self) -> Result<usize, crate::BoxError> {
        let mut seen = std::collections::HashSet::new();
        let mut retired = 0;
        for c in self.storage.list_pending_conflicts()? {
            let _guard = self.lock_file(&c.folder_id, &c.relative_path);
            let check = || -> Result<Option<_>, crate::BoxError> {
                let Some(folder) = self.storage.get_folder(&c.folder_id)? else {
                    return Ok(None);
                };
                let Some(head) = self.storage.get_file(&c.folder_id, &c.relative_path)? else {
                    return Ok(None);
                };
                let Some(remote) = self.storage.get_revision(&c.remote_revision)? else {
                    return Ok(None);
                };
                let Some(local) = self.storage.get_revision(&c.local_revision)? else {
                    return Ok(None);
                };
                let path = safe_join(Path::new(&folder.local_path), &c.relative_path)?;
                let remote_deleted = remote.manifest_hash == crate::dag::DELETION_MANIFEST;
                if head.is_deleted || remote_deleted {
                    crate::engine::fs_utils::verify_folder_marker(
                        Path::new(&folder.local_path),
                        &folder.marker_name,
                    )?;
                }
                let valid_head = if head.is_deleted {
                    !path.try_exists()?
                        && self.storage.is_deletion_revision(&head.current_revision)?
                } else {
                    self.matches_revision(&path, &head.current_revision)?
                };
                if !valid_head
                    || (!remote_deleted
                        && !self.matches_revision(
                            Path::new(&c.staged_payload_path),
                            &c.remote_revision,
                        )?)
                {
                    return Ok(None);
                }

                let key = (
                    c.folder_id.clone(),
                    c.relative_path.clone(),
                    head.current_revision.clone(),
                    if remote_deleted {
                        c.remote_revision.clone()
                    } else {
                        remote.manifest_hash.clone()
                    },
                );
                if head.current_revision != c.local_revision {
                    let dag = MerkleDag::new(&self.storage);
                    if !matches!(
                        dag.find_lca(&head.current_revision, &c.local_revision),
                        LcaResult::FastForwardLocal
                    ) {
                        return Ok(None);
                    }
                    match dag.find_lca(&head.current_revision, &c.remote_revision) {
                        LcaResult::Identical | LcaResult::FastForwardLocal => {
                            return Ok(Some((true, key)))
                        }
                        LcaResult::Diverged { base_revision }
                            if !(head.is_deleted && remote_deleted) =>
                        {
                            // A newer local edit or deletion supersedes the previous prompt.
                            // Keep the staged bytes and invalidate any older UI selection.
                            let bytes = serde_json::to_vec(&(
                                &c.folder_id,
                                &c.relative_path,
                                &head.current_revision,
                                &c.remote_revision,
                            ))?;
                            let id = format!("cnf_{}", blake3::hash(&bytes).to_hex());
                            if let Some(current) = self.storage.get_conflict(&id)? {
                                if current.local_revision == head.current_revision
                                    && current.remote_revision == c.remote_revision
                                    && current.folder_id == c.folder_id
                                    && current.relative_path == c.relative_path
                                    // An explicit decision for this exact pair also supersedes
                                    // old prompts. Preserve the ignored record for reopening.
                                    && (current.status == crate::state::ConflictStatus::Resolved
                                        || remote_deleted
                                        || self.matches_revision(
                                            Path::new(&current.staged_payload_path),
                                            &c.remote_revision,
                                        )?)
                                {
                                    return Ok(Some((true, key)));
                                }
                                return Ok(None);
                            }
                            self.storage.refresh_pending(
                                &c,
                                &head.current_revision,
                                base_revision.as_deref(),
                                &id,
                            )?;
                            return Ok(None);
                        }
                        _ => return Ok(None),
                    }
                }
                if head.is_deleted || remote_deleted {
                    return Ok(Some((false, key)));
                }
                // A later local edit can supersede both identical historical
                // branches. Verify both recorded versions against the saved
                // bytes and keep the payload. Never revert the later edit.
                let equal = self.matches_revision(&path, &c.remote_revision)?
                    || (local.manifest_hash == remote.manifest_hash
                        && self.matches_revision(
                            Path::new(&c.staged_payload_path),
                            &c.local_revision,
                        )?);
                Ok(Some((equal, key)))
            };
            match check() {
                Ok(Some((equal, key))) => {
                    if equal || !seen.insert(key) {
                        retired += self.storage.retire_pending(&c.conflict_id)?;
                    }
                }
                Ok(None) => {}
                Err(error) => warn!(
                    "Skipped conflict {} during verification: {}",
                    c.conflict_id, error
                ),
            }
        }
        Ok(retired)
    }
}
