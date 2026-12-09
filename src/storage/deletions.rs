use super::{params, FileRecord, SqlResult, StorageEngine};
use crate::dag::DELETION_MANIFEST;
use rusqlite::OptionalExtension;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct DeletionRecovery {
    pub id: String,
    pub folder_id: String,
    pub relative_path: String,
    pub deletion_revision: String,
    pub saved_revision: String,
    pub deleted_at: i64,
}

impl StorageEngine {
    pub(crate) fn is_deletion_revision(&self, hash: &str) -> SqlResult<bool> {
        Ok(self
            .get_revision(hash)?
            .is_some_and(|rev| rev.manifest_hash == DELETION_MANIFEST))
    }

    pub(crate) fn pending_deletion_conflicts(
        &self,
        folder: &str,
        path: &str,
    ) -> SqlResult<Vec<(String, String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT c.conflict_id, c.local_revision, c.remote_revision
             FROM quarantine_conflicts c
             JOIN revisions local ON local.revision_hash = c.local_revision
             JOIN revisions remote ON remote.revision_hash = c.remote_revision
             WHERE c.folder_id = ?1 AND c.relative_path = ?2 AND c.status = 'PENDING'
               AND (local.manifest_hash = ?3 OR remote.manifest_hash = ?3)",
        )?;
        let rows = stmt.query_map(params![folder, path, DELETION_MANIFEST], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        rows.collect()
    }

    pub(crate) fn pending_deletions(&self, peer: &str) -> SqlResult<Vec<FileRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT f.folder_id, f.relative_path, f.size, f.mtime_nanos, f.current_revision
             FROM folder_devices share
             JOIN folders folder ON folder.folder_id = share.folder_id
             JOIN files f ON f.folder_id = share.folder_id
             LEFT JOIN deletion_deliveries delivery ON delivery.folder_id = f.folder_id
                AND delivery.relative_path = f.relative_path AND delivery.device_id = share.device_id
                AND delivery.revision = f.current_revision
             WHERE share.device_id = ?1 AND folder.is_paused = 0 AND f.is_deleted = 1
                AND lower(folder.sync_mode) NOT IN ('receiveonly', 'receive_only')
                AND COALESCE(delivery.acknowledged, 0) = 0
             ORDER BY delivery.attempted_at, f.mtime_nanos, f.folder_id, f.relative_path LIMIT 32",
        )?;
        let rows = stmt.query_map([peer], |row| {
            Ok(FileRecord {
                folder_id: row.get(0)?,
                relative_path: row.get(1)?,
                size: row.get::<_, i64>(2)? as u64,
                mtime_nanos: row.get(3)?,
                current_revision: row.get(4)?,
                is_deleted: true,
            })
        })?;
        rows.collect()
    }

    pub(crate) fn record_deletion_delivery(
        &self,
        peer: &str,
        file: &FileRecord,
        revision: &str,
        acknowledged: bool,
    ) -> SqlResult<()> {
        self.conn.lock().unwrap().execute(
            "INSERT INTO deletion_deliveries
             (folder_id, device_id, relative_path, revision, acknowledged, attempted_at)
             SELECT f.folder_id, share.device_id, f.relative_path, f.current_revision, ?5, ?6
             FROM files f JOIN folder_devices share ON share.folder_id = f.folder_id
             WHERE f.folder_id = ?1 AND share.device_id = ?2 AND f.relative_path = ?3
                AND f.current_revision = ?4 AND f.is_deleted = 1
             ON CONFLICT(folder_id, device_id, relative_path) DO UPDATE SET
                revision = excluded.revision, acknowledged = excluded.acknowledged,
                attempted_at = excluded.attempted_at",
            params![
                file.folder_id,
                peer,
                file.relative_path,
                revision,
                acknowledged,
                chrono::Utc::now().timestamp_millis()
            ],
        )?;
        Ok(())
    }

    pub(crate) fn save_deletion_recovery(
        &self,
        file: &FileRecord,
        deletion: &str,
    ) -> SqlResult<()> {
        let id = blake3::hash(
            &serde_json::to_vec(&(&file.folder_id, &file.relative_path, deletion))
                .expect("serializing strings"),
        )
        .to_hex()
        .to_string();
        self.conn.lock().unwrap().execute(
            "INSERT OR IGNORE INTO deletion_recovery
             (id, folder_id, relative_path, deletion_revision, saved_revision, deleted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                file.folder_id,
                file.relative_path,
                deletion,
                file.current_revision,
                chrono::Utc::now().timestamp_millis()
            ],
        )?;
        Ok(())
    }

    pub(crate) fn carry_deletion_recovery(
        &self,
        file: &FileRecord,
        revision: &str,
    ) -> SqlResult<()> {
        let saved: Option<String> = self
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT saved_revision FROM deletion_recovery
             WHERE folder_id = ?1 AND relative_path = ?2 AND deletion_revision = ?3",
                params![file.folder_id, file.relative_path, file.current_revision],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(current_revision) = saved {
            self.save_deletion_recovery(
                &FileRecord {
                    current_revision,
                    ..file.clone()
                },
                revision,
            )?;
        }
        Ok(())
    }

    pub fn list_deletion_recoveries(&self) -> SqlResult<Vec<DeletionRecovery>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(&format!("{RECOVERY_QUERY} ORDER BY r.deleted_at DESC"))?;
        let rows = stmt.query_map([], recovery_from_row)?;
        rows.collect()
    }

    pub(crate) fn get_deletion_recovery(&self, id: &str) -> SqlResult<Option<DeletionRecovery>> {
        self.conn
            .lock()
            .unwrap()
            .query_row(
                &format!("{RECOVERY_QUERY} AND r.id = ?1"),
                [id],
                recovery_from_row,
            )
            .optional()
    }
}

const RECOVERY_QUERY: &str =
    "SELECT r.id, r.folder_id, r.relative_path, r.deletion_revision, r.saved_revision, r.deleted_at
     FROM deletion_recovery r JOIN files f
       ON f.folder_id = r.folder_id AND f.relative_path = r.relative_path
     WHERE f.is_deleted = 1 AND f.current_revision = r.deletion_revision";

fn recovery_from_row(row: &rusqlite::Row<'_>) -> SqlResult<DeletionRecovery> {
    Ok(DeletionRecovery {
        id: row.get(0)?,
        folder_id: row.get(1)?,
        relative_path: row.get(2)?,
        deletion_revision: row.get(3)?,
        saved_revision: row.get(4)?,
        deleted_at: row.get(5)?,
    })
}
