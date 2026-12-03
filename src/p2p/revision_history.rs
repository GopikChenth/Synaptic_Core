use std::collections::{HashMap, HashSet, VecDeque};

use super::P2PManager;
use crate::dag::RevisionNode;
use crate::storage::RevisionRecord;

const MAX_HISTORY: usize = 256;

fn parents(record: &RevisionRecord) -> Vec<String> {
    [record.parent_1.as_ref(), record.parent_2.as_ref()]
        .into_iter()
        .flatten()
        .cloned()
        .collect()
}

impl P2PManager {
    pub(super) fn revision_history(
        &self,
        roots: &[String],
    ) -> rusqlite::Result<Vec<RevisionRecord>> {
        let storage = self.sync_engine.storage();
        let mut seen = HashSet::new();
        let mut pending = VecDeque::from_iter(roots.iter().take(MAX_HISTORY).cloned());
        let mut records = Vec::new();
        while records.len() < MAX_HISTORY {
            let Some(id) = pending.pop_front() else {
                break;
            };
            if seen.insert(id.clone()) {
                if let Some(record) = storage.get_revision(&id)? {
                    pending.extend(parents(&record));
                    records.push(record);
                }
            }
        }
        Ok(records)
    }

    pub(super) fn import_revision_history(
        &self,
        roots: &[String],
        history: &[RevisionRecord],
    ) -> rusqlite::Result<()> {
        let storage = self.sync_engine.storage();
        let records: HashMap<_, _> = history
            .iter()
            .map(|record| (record.revision_hash.as_str(), record))
            .collect();
        let mut pending = VecDeque::from_iter(roots.iter().take(MAX_HISTORY).cloned());
        let mut seen = HashSet::new();
        while seen.len() < MAX_HISTORY {
            let Some(id) = pending.pop_front() else {
                break;
            };
            if !seen.insert(id.clone()) {
                continue;
            }
            if let Some(local) = storage.get_revision(&id)? {
                pending.extend(parents(&local));
            } else if let Some(record) = records.get(id.as_str()) {
                let parent_hashes = parents(record);
                if RevisionNode::compute_hash(
                    &parent_hashes,
                    &record.manifest_hash,
                    &record.author_device,
                    record.sequence_number,
                ) == record.revision_hash
                {
                    storage.insert_revision(record, &[])?;
                    pending.extend(parent_hashes);
                }
            }
        }
        Ok(())
    }
}
