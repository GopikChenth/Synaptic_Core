//! End-to-end integration tests for Synapse Core Control Plane & API Surface.
//!
//! Tests:
//! 1. Content-Defined Chunking & Deduplication via BLAKE3 + CAS
//! 2. Merkle DAG LCA resolution & 3-Way Semantic Auto-Merge (Tier 1)
//! 3. Virtual Quarantine & Staging with Zero Disk Pollution (Tier 2)
//! 4. System endpoints (`/rest/system/*` and `/api/v1/system/*`)
//! 5. Cluster pairing & device management (`/rest/cluster/*`, `/api/v1/cluster/*`, `/api/v1/devices/*`)
//! 6. Folder controls, status, completion, rescan, ignores, and sharing (`/rest/db/*`, `/api/v1/folders/*`)
//! 7. Quarantined conflict inspection, 3-way diff generation, and Tier 3 resolution actions
//! 8. WebSocket real-time event streaming and ping/pong (`/api/v1/events` and `/rest/events`)

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

use synapse_core::api::{
    AcceptFolderPayload, ApiServer, AppState, DiffResponse, FolderDto, IgnoresRequest,
    RegisterFolderRequest, RejectFolderPayload, SystemStatusResponse, SystemVersionResponse,
};
use synapse_core::chunker::Chunker;
use synapse_core::conflict::{diff3, ConflictEngine, CoreEvent, ResolveAction, ResolveRequest};
use synapse_core::dag::RevisionNode;
use synapse_core::engine::SyncEngine;
use synapse_core::storage::{
    DeviceCompletionMetrics, DeviceRecord, FolderRecord, FolderStatusMetrics, PendingDeviceRecord,
    PendingFolderRecord, StorageEngine,
};

struct TestHarness {
    temp_dir: PathBuf,
    storage: StorageEngine,
    sync_engine: SyncEngine,
    #[allow(dead_code)]
    conflict_engine: Arc<ConflictEngine>,
    app_state: AppState,
}

impl TestHarness {
    fn new() -> Self {
        let temp_dir = std::env::temp_dir().join(format!("synapse_integ_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&temp_dir).unwrap();

        let storage = StorageEngine::new(&temp_dir).unwrap();
        let (tx, _) = tokio::sync::broadcast::channel(128);
        let device_id = "test_dev_01".to_string();

        let conflict_engine = Arc::new(ConflictEngine::new(
            storage.clone(),
            tx.clone(),
            device_id.clone(),
        ));

        let sync_engine = SyncEngine::new(storage.clone(), conflict_engine.clone(), tx, device_id);

        let app_state = AppState {
            start_time: std::time::Instant::now(),
            sync_engine: sync_engine.clone(),
            auth_token: None,
            peer_count: Arc::new(AtomicUsize::new(0)),
            shutdown_tx: None,
            pairing: None,
            watchers: Arc::default(),
        };

        Self {
            temp_dir,
            storage,
            sync_engine,
            conflict_engine,
            app_state,
        }
    }

    /// Helper to stage a quarantined conflict with distinct base, local, and remote edits.
    fn stage_conflict(
        &self,
        folder_id: &str,
        file_rel: &str,
        base_text: &str,
        local_text: &str,
        remote_text: &str,
        remote_author: &str,
    ) -> String {
        let folder = self.storage.get_folder(folder_id).unwrap().unwrap();
        let folder_path = PathBuf::from(&folder.local_path);
        let file_path = folder_path.join(file_rel);

        // 1. Base file
        fs::write(&file_path, base_text).unwrap();
        self.sync_engine
            .index_single_file(folder_id, file_rel)
            .unwrap();
        let base_file = self.storage.get_file(folder_id, file_rel).unwrap().unwrap();

        // 2. Local edit
        fs::write(&file_path, local_text).unwrap();
        self.sync_engine
            .index_single_file(folder_id, file_rel)
            .unwrap();

        // 3. Remote edit
        let chunker = Chunker::default();
        let (remote_chunks, remote_manifest) = chunker.chunk_slice(remote_text.as_bytes());
        for (info, data) in &remote_chunks {
            self.storage.put_chunk(&info.chunk_hash, data).unwrap();
        }
        let remote_chunk_hashes: Vec<String> = remote_chunks
            .into_iter()
            .map(|(c, _)| c.chunk_hash)
            .collect();

        let remote_rev = RevisionNode::new(
            vec![base_file.current_revision.clone()],
            remote_manifest,
            remote_author.into(),
            3003,
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
            remote_text.len() as u64,
        );

        // 4. Reconcile remote revision (triggers Tier 2 quarantine due to overlapping edits)
        self.sync_engine
            .reconcile_remote_revision(
                folder_id,
                file_rel,
                &remote_rev,
                &remote_chunk_hashes,
                remote_text.as_bytes(),
            )
            .unwrap();

        let conflicts = self.storage.list_pending_conflicts().unwrap();
        let c = conflicts
            .iter()
            .find(|c| c.relative_path == file_rel)
            .expect("Quarantined conflict must exist");
        c.conflict_id.clone()
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

// =============================================================================
// TEST 1: TIER 1 AUTOMATED 3-WAY MERGE
// =============================================================================

#[tokio::test]
async fn test_tier1_automated_3way_merge() {
    let harness = TestHarness::new();
    let folder_path = harness.temp_dir.join("notes");
    fs::create_dir_all(&folder_path).unwrap();

    let folder_id = "notes_vault";
    harness
        .storage
        .add_folder(&FolderRecord::new(folder_id, folder_path.to_string_lossy()))
        .unwrap();

    // 1. Create Base File
    let file_rel = "doc.md";
    let file_path = folder_path.join(file_rel);
    let base_content = "# Project Notes\n\nSection A: Introduction\n\nSection B: Conclusion\n";
    fs::write(&file_path, base_content).unwrap();

    harness
        .sync_engine
        .index_single_file(folder_id, file_rel)
        .unwrap();
    let base_file = harness
        .storage
        .get_file(folder_id, file_rel)
        .unwrap()
        .unwrap();
    let base_rev_hash = base_file.current_revision.clone();

    // 2. Local Edits Section A
    let local_content = "# Project Notes\n\nSection A: Introduction with Desktop details\n\nSection B: Conclusion\n";
    fs::write(&file_path, local_content).unwrap();
    harness
        .sync_engine
        .index_single_file(folder_id, file_rel)
        .unwrap();
    let local_file = harness
        .storage
        .get_file(folder_id, file_rel)
        .unwrap()
        .unwrap();
    let local_rev_hash = local_file.current_revision.clone();

    // 3. Remote Edits Section B (Concurrent edit, diverged from Base)
    let remote_content =
        "# Project Notes\n\nSection A: Introduction\n\nSection B: Conclusion updated by Mobile\n";
    let chunker = Chunker::default();
    let (remote_chunks, remote_manifest) = chunker.chunk_slice(remote_content.as_bytes());
    for (info, data) in &remote_chunks {
        harness.storage.put_chunk(&info.chunk_hash, data).unwrap();
    }
    let remote_chunk_hashes: Vec<String> = remote_chunks
        .into_iter()
        .map(|(c, _)| c.chunk_hash)
        .collect();

    let remote_rev = RevisionNode::new(
        vec![base_rev_hash.clone()],
        remote_manifest,
        "mobile_device_02".into(),
        1001,
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
        remote_content.len() as u64,
    );

    // 4. Reconcile Remote Revision
    harness
        .sync_engine
        .reconcile_remote_revision(
            folder_id,
            file_rel,
            &remote_rev,
            &remote_chunk_hashes,
            remote_content.as_bytes(),
        )
        .unwrap();

    // 5. Verify Clean 3-Way Auto-Merge on disk
    let merged_on_disk = fs::read_to_string(&file_path).unwrap();
    assert!(merged_on_disk.contains("Section A: Introduction with Desktop details"));
    assert!(merged_on_disk.contains("Section B: Conclusion updated by Mobile"));

    // Verify 2-parent merge commit
    let updated_file = harness
        .storage
        .get_file(folder_id, file_rel)
        .unwrap()
        .unwrap();
    let merge_rev = harness
        .storage
        .get_revision(&updated_file.current_revision)
        .unwrap()
        .unwrap();
    assert_eq!(merge_rev.parent_1, Some(local_rev_hash));
    assert_eq!(merge_rev.parent_2, Some(remote_rev.revision_hash));

    // Zero conflicts in quarantine!
    let conflicts = harness.storage.list_pending_conflicts().unwrap();
    assert_eq!(conflicts.len(), 0);
}

#[test]
fn unreadable_ancestry_and_invalid_utf8_are_quarantined() {
    let harness = TestHarness::new();
    let root = harness.temp_dir.join("unmergeable");
    fs::create_dir_all(&root).unwrap();
    harness
        .storage
        .add_folder(&FolderRecord::new("unmergeable", root.to_string_lossy()))
        .unwrap();

    for (name, base, local, remote) in [
        (
            "missing-base.md",
            None,
            b"local bytes".as_slice(),
            b"other bytes".as_slice(),
        ),
        (
            "invalid-text.md",
            Some(
                b"first
second
"
                .as_slice(),
            ),
            b"\xff
second
",
            b"first
other
",
        ),
    ] {
        let conflict_engine = harness.sync_engine.conflict_engine();
        let base = base.map(|bytes| {
            conflict_engine
                .commit_revision("unmergeable", name, bytes, vec![], 0)
                .unwrap()
        });
        let parents = base
            .iter()
            .map(|revision| revision.revision_hash.clone())
            .collect::<Vec<_>>();
        let local_revision = conflict_engine
            .commit_revision("unmergeable", name, local, parents.clone(), 1)
            .unwrap();
        fs::write(root.join(name), local).unwrap();
        let chunker = Chunker::default();
        let (chunks, manifest) = chunker.chunk_slice(remote);
        let remote_revision = RevisionNode::new(
            parents,
            manifest,
            "remote".into(),
            42,
            2,
            remote.len() as u64,
        );
        let hashes = chunks
            .iter()
            .map(|(info, _)| info.chunk_hash.clone())
            .collect::<Vec<_>>();
        harness
            .sync_engine
            .reconcile_remote_revision("unmergeable", name, &remote_revision, &hashes, remote)
            .unwrap();

        assert_eq!(fs::read(root.join(name)).unwrap(), local);
        let conflict = harness
            .storage
            .list_pending_conflicts()
            .unwrap()
            .into_iter()
            .find(|conflict| conflict.relative_path == name)
            .expect("must quarantine without a valid text ancestor");
        assert_eq!(conflict.local_revision, local_revision.revision_hash);
        assert_eq!(fs::read(conflict.staged_payload_path).unwrap(), remote);
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

// =============================================================================
// TEST 2: TIER 2 VIRTUAL QUARANTINE ZERO DISK POLLUTION
// =============================================================================

#[test]
fn identical_binary_branches_converge_and_legacy_duplicates_are_retained() {
    let h = TestHarness::new();
    let root = h.temp_dir.join("vault");
    fs::create_dir_all(&root).unwrap();
    let mut folder = FolderRecord::new("vault", root.to_string_lossy());
    folder.conflict_policy = "MANUAL".into();
    h.storage.add_folder(&folder).unwrap();
    let name = "a.jpg";
    let bytes = b"a\0b";
    fs::write(root.join(name), bytes).unwrap();
    h.sync_engine.index_single_file("vault", name).unwrap();
    let head = h.storage.get_file("vault", name).unwrap().unwrap();
    let chunks = h
        .storage
        .get_revision_chunks(&head.current_revision)
        .unwrap();
    let remote = RevisionNode::new(
        vec![],
        Chunker::compute_manifest_hash(&chunks),
        "peer".into(),
        9,
        123,
        3,
    );
    for _ in 0..2 {
        h.sync_engine
            .reconcile_remote_revision("vault", name, &remote, &chunks, bytes)
            .unwrap();
    }
    let new = h.storage.get_file("vault", name).unwrap().unwrap();
    let merged = h
        .storage
        .get_revision(&new.current_revision)
        .unwrap()
        .unwrap();
    assert!(merged.parent_2.is_some());
    assert_eq!(h.storage.pending_file_count().unwrap(), 0);
    for id in ["old1", "old2"] {
        h.storage
            .stage_quarantine_conflict(
                id,
                "vault",
                name,
                None,
                &head.current_revision,
                &remote.revision_hash,
                bytes,
            )
            .unwrap();
    }
    assert_eq!(h.storage.pending_file_count().unwrap(), 1);
    fs::write(root.join(name), b"new").unwrap();
    assert_eq!(
        h.sync_engine.conflict_engine().reconcile_pending().unwrap(),
        0
    );
    fs::write(root.join(name), bytes).unwrap();
    assert_eq!(
        h.sync_engine.conflict_engine().reconcile_pending().unwrap(),
        2
    );
    assert_eq!(h.storage.pending_file_count().unwrap(), 0);
    assert_eq!(
        fs::read(
            h.storage
                .get_conflict("old1")
                .unwrap()
                .unwrap()
                .staged_payload_path
        )
        .unwrap(),
        bytes
    );
}

#[test]
fn folder_preferences_only_select_the_requested_version() {
    for (policy, winner) in [
        ("KEEP_BOTH", "local"),
        ("ACCEPT_LOCAL", "local"),
        ("ACCEPT_REMOTE", "remote"),
    ] {
        let h = TestHarness::new();
        let root = h.temp_dir.join("docs");
        fs::create_dir_all(&root).unwrap();
        let mut folder = FolderRecord::new("docs", root.to_string_lossy());
        folder.conflict_policy = policy.into();
        h.storage.add_folder(&folder).unwrap();
        fs::write(root.join("a.txt"), "local").unwrap();
        h.sync_engine.index_single_file("docs", "a.txt").unwrap();
        let bytes = b"remote";
        let chunks = vec![Chunker::hash_block(bytes)];
        let rev = RevisionNode::new(
            vec![],
            Chunker::compute_manifest_hash(&chunks),
            "peer".into(),
            11,
            123,
            6,
        );
        h.sync_engine
            .reconcile_remote_revision("docs", "a.txt", &rev, &chunks, bytes)
            .unwrap();
        assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), winner);
        assert_eq!(h.storage.pending_file_count().unwrap(), 0);
    }
}

#[tokio::test]
async fn test_tier2_virtual_quarantine_zero_pollution() {
    let harness = TestHarness::new();
    let folder_path = harness.temp_dir.join("vault");
    fs::create_dir_all(&folder_path).unwrap();

    let folder_id = "vault";
    harness
        .storage
        .add_folder(&FolderRecord::new(folder_id, folder_path.to_string_lossy()))
        .unwrap();

    // 1. Base File
    let file_rel = "todo.txt";
    let file_path = folder_path.join(file_rel);
    let base_content = "Task 1: Pending\nTask 2: In Progress\n";
    fs::write(&file_path, base_content).unwrap();
    harness
        .sync_engine
        .index_single_file(folder_id, file_rel)
        .unwrap();
    let base_file = harness
        .storage
        .get_file(folder_id, file_rel)
        .unwrap()
        .unwrap();

    // 2. Local Edits Task 2
    let local_content = "Task 1: Pending\nTask 2: Finished by Alice\n";
    fs::write(&file_path, local_content).unwrap();
    harness
        .sync_engine
        .index_single_file(folder_id, file_rel)
        .unwrap();

    // 3. Remote concurrently edits Task 2 differently (OVERLAPPING EDIT)
    let remote_content = "Task 1: Pending\nTask 2: Blocked by Bob\n";
    let chunker = Chunker::default();
    let (remote_chunks, remote_manifest) = chunker.chunk_slice(remote_content.as_bytes());
    for (info, data) in &remote_chunks {
        harness.storage.put_chunk(&info.chunk_hash, data).unwrap();
    }
    let remote_chunk_hashes: Vec<String> = remote_chunks
        .into_iter()
        .map(|(c, _)| c.chunk_hash)
        .collect();

    let remote_rev = RevisionNode::new(
        vec![base_file.current_revision.clone()],
        remote_manifest,
        "bob_device".into(),
        2002,
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0),
        remote_content.len() as u64,
    );

    // 4. Reconcile
    harness
        .sync_engine
        .reconcile_remote_revision(
            folder_id,
            file_rel,
            &remote_rev,
            &remote_chunk_hashes,
            remote_content.as_bytes(),
        )
        .unwrap();

    // A retransmission must not create another prompt or staged copy.
    harness
        .sync_engine
        .reconcile_remote_revision(
            folder_id,
            file_rel,
            &remote_rev,
            &remote_chunk_hashes,
            remote_content.as_bytes(),
        )
        .unwrap();
    // 5. CRITICAL CHECK: ZERO FILESYSTEM POLLUTION!
    let disk_content = fs::read_to_string(&file_path).unwrap();
    assert_eq!(disk_content, local_content);

    let folder_entries: Vec<_> = fs::read_dir(&folder_path).unwrap().collect();
    assert_eq!(
        folder_entries.len(),
        1,
        "User directory must not contain .sync-conflict-* clutter"
    );

    // 6. Conflicting version safely quarantined in internal staging
    let conflicts = harness.storage.list_pending_conflicts().unwrap();
    assert_eq!(conflicts.len(), 1);
    let conflict = &conflicts[0];
    assert_eq!(conflict.relative_path, file_rel);
    assert_eq!(conflict.status, "PENDING");
    assert!(PathBuf::from(&conflict.staged_payload_path).exists());
}

// =============================================================================
// TEST 3: ALL SYSTEM ENDPOINTS (/rest/system/* & /api/v1/system/*)
// =============================================================================

#[tokio::test]
async fn test_system_endpoints_all() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    // 1. /rest/system/ping and /api/v1/system/ping
    let req_ping_rest = Request::builder()
        .uri("/rest/system/ping")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ping_rest = router.clone().oneshot(req_ping_rest).await.unwrap();
    assert_eq!(res_ping_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ping_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["ping"], "pong");

    let req_ping_v1 = Request::builder()
        .uri("/api/v1/system/ping")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ping_v1 = router.clone().oneshot(req_ping_v1).await.unwrap();
    assert_eq!(res_ping_v1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ping_v1.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["ping"], "pong");

    // 2. /rest/system/version and /api/v1/system/version
    let req_ver_rest = Request::builder()
        .uri("/rest/system/version")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ver_rest = router.clone().oneshot(req_ver_rest).await.unwrap();
    assert_eq!(res_ver_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ver_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let ver_rest: SystemVersionResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ver_rest.version, concat!("v", env!("CARGO_PKG_VERSION")));
    assert_eq!(ver_rest.codename, "Synapse-SynapticCore");
    assert!(!ver_rest.os.is_empty());
    assert!(!ver_rest.arch.is_empty());

    let req_ver_v1 = Request::builder()
        .uri("/api/v1/system/version")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ver_v1 = router.clone().oneshot(req_ver_v1).await.unwrap();
    assert_eq!(res_ver_v1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ver_v1.into_body(), usize::MAX)
        .await
        .unwrap();
    let ver_v1: SystemVersionResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(ver_v1.version, concat!("v", env!("CARGO_PKG_VERSION")));
    assert_eq!(ver_v1.codename, "Synapse-SynapticCore");

    // 3. /rest/system/status and /api/v1/system/status
    let req_status_rest = Request::builder()
        .uri("/rest/system/status")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_status_rest = router.clone().oneshot(req_status_rest).await.unwrap();
    assert_eq!(res_status_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_status_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let status_rest: SystemStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_rest.device_id, "test_dev_01");
    assert_eq!(status_rest.sync_state, "IDLE");
    assert_eq!(status_rest.monitored_folders_count, 0);
    assert_eq!(status_rest.pending_conflicts_count, 0);
    assert_eq!(status_rest.peer_count, 0);
    assert!(status_rest.memory_footprint_bytes > 0);

    let req_status_v1 = Request::builder()
        .uri("/api/v1/system/status")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_status_v1 = router.clone().oneshot(req_status_v1).await.unwrap();
    assert_eq!(res_status_v1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_status_v1.into_body(), usize::MAX)
        .await
        .unwrap();
    let status_v1: SystemStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_v1.device_id, "test_dev_01");

    // 4. /rest/system/connections and /api/v1/connections
    let dev = DeviceRecord {
        device_id: "DEV_PEER_01".into(),
        name: "Remote Workstation".into(),
        addresses: vec!["10.0.0.12:9190".into()],
        is_paused: false,
        is_trusted: false,
        introducer: false,
        cert_name: None,
        created_at: 123456,
    };
    harness.storage.add_device(&dev).unwrap();

    let req_conn_rest = Request::builder()
        .uri("/rest/system/connections")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_conn_rest = router.clone().oneshot(req_conn_rest).await.unwrap();
    assert_eq!(res_conn_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_conn_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let conn_map: HashMap<String, synapse_core::storage::PeerConnectionMetrics> =
        serde_json::from_slice(&body).unwrap();
    assert!(conn_map.contains_key("DEV_PEER_01"));
    let peer_metrics = &conn_map["DEV_PEER_01"];
    assert_eq!(peer_metrics.device_id, "DEV_PEER_01");
    assert_eq!(peer_metrics.address, "10.0.0.12:9190");
    // Never heard from: a paired-but-silent device is not reported as connected.
    assert!(!peer_metrics.is_connected);

    // A heartbeat (discovery announcement / protocol message) brings it online.
    harness
        .sync_engine
        .peer_presence()
        .heard_from("DEV_PEER_01");
    let req_conn_rest = Request::builder()
        .uri("/rest/system/connections")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_conn_rest = router.clone().oneshot(req_conn_rest).await.unwrap();
    let body = axum::body::to_bytes(res_conn_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let conn_map: HashMap<String, synapse_core::storage::PeerConnectionMetrics> =
        serde_json::from_slice(&body).unwrap();
    assert!(conn_map["DEV_PEER_01"].is_connected);

    let req_conn_v1 = Request::builder()
        .uri("/api/v1/connections")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_conn_v1 = router.clone().oneshot(req_conn_v1).await.unwrap();
    assert_eq!(res_conn_v1.status(), StatusCode::OK);

    // 5. /rest/system/shutdown and /api/v1/system/shutdown
    let req_sd_rest = Request::builder()
        .uri("/rest/system/shutdown")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_sd_rest = router.clone().oneshot(req_sd_rest).await.unwrap();
    assert_eq!(res_sd_rest.status(), StatusCode::OK);

    let req_sd_v1 = Request::builder()
        .uri("/api/v1/system/shutdown")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_sd_v1 = router.clone().oneshot(req_sd_v1).await.unwrap();
    assert_eq!(res_sd_v1.status(), StatusCode::OK);

    // 6. /rest/system/restart and /api/v1/system/restart
    // This bare router has no engine loop around it, so it must say so instead of
    // pretending (the real daemon restart is covered in tests/daemon_lifecycle.rs).
    for uri in ["/rest/system/restart", "/api/v1/system/restart"] {
        let req = Request::builder()
            .uri(uri)
            .method("POST")
            .body(Body::empty())
            .unwrap();
        let res = router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE, "{uri}");
    }
}

// =============================================================================
// TEST 4: ALL CLUSTER PAIRING & DEVICE ENDPOINTS
// =============================================================================

#[tokio::test]
async fn test_cluster_pairing_and_devices_all() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    // 1. Pending Device Invitations (GET via /rest & /api/v1)
    let pending_dev1 = PendingDeviceRecord {
        device_id: "MF7F22G-ABCD123-WXYZ789-KLMN456".into(),
        name: "MacBook Pro".into(),
        address: "192.168.1.50:9190".into(),
        received_at: 1000,
        cert_pin: None,
    };
    harness.storage.add_pending_device(&pending_dev1).unwrap();

    let req_p1 = Request::builder()
        .uri("/rest/cluster/pending/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_p1 = router.clone().oneshot(req_p1).await.unwrap();
    assert_eq!(res_p1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_p1.into_body(), usize::MAX)
        .await
        .unwrap();
    let list: Vec<PendingDeviceRecord> = serde_json::from_slice(&body).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].device_id, pending_dev1.device_id);

    let req_p2 = Request::builder()
        .uri("/api/v1/cluster/pending/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_p2 = router.clone().oneshot(req_p2).await.unwrap();
    assert_eq!(res_p2.status(), StatusCode::OK);

    // 2. Accept Pending Device via /api/v1/cluster/pending/devices/:id/accept
    let accept_uri = format!(
        "/api/v1/cluster/pending/devices/{}/accept",
        pending_dev1.device_id
    );
    let req_accept = Request::builder()
        .uri(&accept_uri)
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_accept = router.clone().oneshot(req_accept).await.unwrap();
    assert_eq!(res_accept.status(), StatusCode::OK);

    // Verify moved to paired devices
    let req_devs = Request::builder()
        .uri("/api/v1/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_devs = router.clone().oneshot(req_devs).await.unwrap();
    assert_eq!(res_devs.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_devs.into_body(), usize::MAX)
        .await
        .unwrap();
    let paired: Vec<DeviceRecord> = serde_json::from_slice(&body).unwrap();
    assert_eq!(paired.len(), 1);
    assert_eq!(paired[0].device_id, pending_dev1.device_id);

    // Verify removed from pending
    let pending_after = harness.storage.list_pending_devices().unwrap();
    assert_eq!(pending_after.len(), 0);

    // 3. Reject Pending Device via /rest/cluster/pending/devices/:id/reject
    let pending_dev2 = PendingDeviceRecord {
        device_id: "STRANGER-DEVICE-9999".into(),
        name: "Unknown Node".into(),
        address: "10.10.10.10:9190".into(),
        received_at: 2000,
        cert_pin: None,
    };
    harness.storage.add_pending_device(&pending_dev2).unwrap();

    let reject_uri = format!(
        "/rest/cluster/pending/devices/{}/reject",
        pending_dev2.device_id
    );
    let req_rej = Request::builder()
        .uri(&reject_uri)
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_rej = router.clone().oneshot(req_rej).await.unwrap();
    assert_eq!(res_rej.status(), StatusCode::OK);

    let pending_after_rej = harness.storage.list_pending_devices().unwrap();
    assert_eq!(pending_after_rej.len(), 0);

    // 4. Device Management: Add via /api/v1/devices and /rest/system/devices
    let dev_alpha = DeviceRecord {
        device_id: "ALPHA-DEV-001".into(),
        name: "Alpha Machine".into(),
        addresses: vec!["192.168.1.100:9190".into()],
        is_paused: false,
        is_trusted: false,
        introducer: false,
        cert_name: None,
        created_at: 3000,
    };
    let dev_alpha_json = serde_json::to_string(&dev_alpha).unwrap();
    let req_add_v1 = Request::builder()
        .uri("/api/v1/devices")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(dev_alpha_json))
        .unwrap();
    let res_add_v1 = router.clone().oneshot(req_add_v1).await.unwrap();
    assert_eq!(res_add_v1.status(), StatusCode::CREATED);

    let dev_beta = DeviceRecord {
        device_id: "BETA-DEV-002".into(),
        name: "Beta Machine".into(),
        addresses: vec!["192.168.1.101:9190".into()],
        is_paused: false,
        is_trusted: false,
        introducer: false,
        cert_name: None,
        created_at: 4000,
    };
    let dev_beta_json = serde_json::to_string(&dev_beta).unwrap();
    let req_add_rest = Request::builder()
        .uri("/rest/system/devices")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(dev_beta_json))
        .unwrap();
    let res_add_rest = router.clone().oneshot(req_add_rest).await.unwrap();
    assert_eq!(res_add_rest.status(), StatusCode::CREATED);

    // Verify GET /api/v1/devices/:id
    let req_get_dev = Request::builder()
        .uri("/api/v1/devices/ALPHA-DEV-001")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_get_dev = router.clone().oneshot(req_get_dev).await.unwrap();
    assert_eq!(res_get_dev.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_get_dev.into_body(), usize::MAX)
        .await
        .unwrap();
    let fetched_dev: DeviceRecord = serde_json::from_slice(&body).unwrap();
    assert_eq!(fetched_dev.name, "Alpha Machine");

    // Non-existent device returns 404
    let req_get_404 = Request::builder()
        .uri("/api/v1/devices/DOES-NOT-EXIST")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_get_404 = router.clone().oneshot(req_get_404).await.unwrap();
    assert_eq!(res_get_404.status(), StatusCode::NOT_FOUND);

    // Pause & Resume Device
    let req_pause = Request::builder()
        .uri("/api/v1/devices/ALPHA-DEV-001/pause")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_pause = router.clone().oneshot(req_pause).await.unwrap();
    assert_eq!(res_pause.status(), StatusCode::OK);
    let d = harness
        .storage
        .get_device("ALPHA-DEV-001")
        .unwrap()
        .unwrap();
    assert!(d.is_paused);

    let req_resume = Request::builder()
        .uri("/api/v1/devices/ALPHA-DEV-001/resume")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_resume = router.clone().oneshot(req_resume).await.unwrap();
    assert_eq!(res_resume.status(), StatusCode::OK);
    let d = harness
        .storage
        .get_device("ALPHA-DEV-001")
        .unwrap()
        .unwrap();
    assert!(!d.is_paused);

    // Delete Device
    let req_del = Request::builder()
        .uri("/api/v1/devices/ALPHA-DEV-001")
        .method("DELETE")
        .body(Body::empty())
        .unwrap();
    let res_del = router.clone().oneshot(req_del).await.unwrap();
    assert_eq!(res_del.status(), StatusCode::NO_CONTENT);
    assert!(harness
        .storage
        .get_device("ALPHA-DEV-001")
        .unwrap()
        .is_none());

    // 5. Pending Folders Invitations
    let p_folder = PendingFolderRecord {
        folder_id: "shared_team_folder".into(),
        device_id: "BETA-DEV-002".into(),
        folder_label: "Team Vault".into(),
        offered_at: 5000,
    };
    harness.storage.add_pending_folder(&p_folder).unwrap();

    let req_pf_rest = Request::builder()
        .uri("/rest/cluster/pending/folders")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_pf_rest = router.clone().oneshot(req_pf_rest).await.unwrap();
    assert_eq!(res_pf_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_pf_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let p_folders: Vec<PendingFolderRecord> = serde_json::from_slice(&body).unwrap();
    assert_eq!(p_folders.len(), 1);
    assert_eq!(p_folders[0].folder_id, "shared_team_folder");

    let req_pf_v1 = Request::builder()
        .uri("/api/v1/cluster/pending/folders")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_pf_v1 = router.clone().oneshot(req_pf_v1).await.unwrap();
    assert_eq!(res_pf_v1.status(), StatusCode::OK);

    // Accept pending folder
    let team_folder_path = harness.temp_dir.join("team_vault");
    fs::create_dir_all(&team_folder_path).unwrap();
    let accept_folder_payload = serde_json::to_string(&AcceptFolderPayload {
        device_id: "BETA-DEV-002".into(),
        local_path: team_folder_path.to_string_lossy().to_string(),
    })
    .unwrap();

    let req_af = Request::builder()
        .uri("/api/v1/cluster/pending/folders/shared_team_folder/accept")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(accept_folder_payload))
        .unwrap();
    let res_af = router.clone().oneshot(req_af).await.unwrap();
    assert_eq!(res_af.status(), StatusCode::OK);

    // Verify folder created and shared
    let team_devs = harness
        .storage
        .list_folder_devices("shared_team_folder")
        .unwrap();
    assert_eq!(team_devs, vec!["BETA-DEV-002".to_string()]);

    // Reject pending folder
    let p_folder_rej = PendingFolderRecord {
        folder_id: "junk_folder".into(),
        device_id: "BETA-DEV-002".into(),
        folder_label: "Junk".into(),
        offered_at: 6000,
    };
    harness.storage.add_pending_folder(&p_folder_rej).unwrap();

    let rej_folder_payload = serde_json::to_string(&RejectFolderPayload {
        device_id: "BETA-DEV-002".into(),
    })
    .unwrap();
    let req_rf = Request::builder()
        .uri("/rest/cluster/pending/folders/junk_folder/reject")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(rej_folder_payload))
        .unwrap();
    let res_rf = router.clone().oneshot(req_rf).await.unwrap();
    assert_eq!(res_rf.status(), StatusCode::OK);
    assert_eq!(harness.storage.list_pending_folders().unwrap().len(), 0);
}

// =============================================================================
// TEST 5: ALL FOLDER ENDPOINTS (/rest/db/* & /api/v1/folders/*)
// =============================================================================

#[tokio::test]
async fn test_folder_lifecycle_controls_status_and_ignores() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    // 1. Register Folder via /api/v1/folders and /rest/system/folders
    let folder_v1_path = harness.temp_dir.join("folder_v1");
    fs::create_dir_all(&folder_v1_path).unwrap();

    let reg_v1 = RegisterFolderRequest {
        folder_id: "vault_v1".into(),
        local_path: folder_v1_path.to_string_lossy().to_string(),
        conflict_policy: "THREE_WAY_AUTO".into(),
        sync_mode: Some("SEND_RECEIVE".into()),
        pull_order: Some("ALPHABETICAL".into()),
        versioning_type: Some("SIMPLE".into()),
        versioning_keep_days: Some(30),
        marker_name: Some(".stfolder".into()),
        is_paused: None,
        shared_devices: None,
    };
    let req_reg_v1 = Request::builder()
        .uri("/api/v1/folders")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&reg_v1).unwrap()))
        .unwrap();
    let res_reg_v1 = router.clone().oneshot(req_reg_v1).await.unwrap();
    assert_eq!(res_reg_v1.status(), StatusCode::CREATED);

    let folder_rest_path = harness.temp_dir.join("folder_rest");
    fs::create_dir_all(&folder_rest_path).unwrap();
    let reg_rest = RegisterFolderRequest {
        folder_id: "vault_rest".into(),
        local_path: folder_rest_path.to_string_lossy().to_string(),
        conflict_policy: "THREE_WAY_AUTO".into(),
        sync_mode: None,
        pull_order: None,
        versioning_type: None,
        versioning_keep_days: None,
        marker_name: None,
        is_paused: None,
        shared_devices: None,
    };
    let req_reg_rest = Request::builder()
        .uri("/rest/system/folders")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&reg_rest).unwrap()))
        .unwrap();
    let res_reg_rest = router.clone().oneshot(req_reg_rest).await.unwrap();
    assert_eq!(res_reg_rest.status(), StatusCode::CREATED);

    // List folders via GET /api/v1/folders and /rest/system/folders
    let req_list_v1 = Request::builder()
        .uri("/api/v1/folders")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_list_v1 = router.clone().oneshot(req_list_v1).await.unwrap();
    assert_eq!(res_list_v1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_list_v1.into_body(), usize::MAX)
        .await
        .unwrap();
    let dtos: Vec<FolderDto> = serde_json::from_slice(&body).unwrap();
    assert_eq!(dtos.len(), 2);

    let req_list_rest = Request::builder()
        .uri("/rest/system/folders")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_list_rest = router.clone().oneshot(req_list_rest).await.unwrap();
    assert_eq!(res_list_rest.status(), StatusCode::OK);

    // 2. Folder Status: /rest/db/status?folder=vault_v1 and /api/v1/folders/:id/status
    // Write and index a file
    let sample_file = folder_v1_path.join("file1.txt");
    fs::write(&sample_file, "Hello Synapse!").unwrap();
    harness
        .sync_engine
        .index_single_file("vault_v1", "file1.txt")
        .unwrap();

    // Registration kicks off a background scan; wait for it to settle so the
    // assertions below don't race it (state would briefly read "scanning").
    let mut status_rest: Option<FolderStatusMetrics> = None;
    for _ in 0..100 {
        let req_st_rest = Request::builder()
            .uri("/rest/db/status?folder=vault_v1")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let res_st_rest = router.clone().oneshot(req_st_rest).await.unwrap();
        assert_eq!(res_st_rest.status(), StatusCode::OK);
        let body = axum::body::to_bytes(res_st_rest.into_body(), usize::MAX)
            .await
            .unwrap();
        let st: FolderStatusMetrics = serde_json::from_slice(&body).unwrap();
        if st.state == "idle" {
            status_rest = Some(st);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let status_rest = status_rest.expect("folder never returned to idle after initial scan");
    assert_eq!(status_rest.folder_id, "vault_v1");
    assert_eq!(status_rest.state, "idle");
    assert_eq!(status_rest.local_files, 1);
    assert_eq!(status_rest.completion_pct, 100.0);

    // Missing folder query parameter returns 400 Bad Request
    let req_st_bad = Request::builder()
        .uri("/rest/db/status")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_st_bad = router.clone().oneshot(req_st_bad).await.unwrap();
    assert_eq!(res_st_bad.status(), StatusCode::BAD_REQUEST);

    let req_st_v1 = Request::builder()
        .uri("/api/v1/folders/vault_v1/status")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_st_v1 = router.clone().oneshot(req_st_v1).await.unwrap();
    assert_eq!(res_st_v1.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_st_v1.into_body(), usize::MAX)
        .await
        .unwrap();
    let status_v1: FolderStatusMetrics = serde_json::from_slice(&body).unwrap();
    assert_eq!(status_v1.local_files, 1);

    // 3. Folder Completion: /rest/db/completion?folder=vault_v1 and /api/v1/folders/:id/completion
    let req_comp_rest = Request::builder()
        .uri("/rest/db/completion?folder=vault_v1")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_comp_rest = router.clone().oneshot(req_comp_rest).await.unwrap();
    assert_eq!(res_comp_rest.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_comp_rest.into_body(), usize::MAX)
        .await
        .unwrap();
    let comp_rest: DeviceCompletionMetrics = serde_json::from_slice(&body).unwrap();
    assert_eq!(comp_rest.folder_id, "vault_v1");
    assert_eq!(comp_rest.completion_pct, 100.0);

    let req_comp_bad = Request::builder()
        .uri("/rest/db/completion")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_comp_bad = router.clone().oneshot(req_comp_bad).await.unwrap();
    assert_eq!(res_comp_bad.status(), StatusCode::BAD_REQUEST);

    let req_comp_v1 = Request::builder()
        .uri("/api/v1/folders/vault_v1/completion")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_comp_v1 = router.clone().oneshot(req_comp_v1).await.unwrap();
    assert_eq!(res_comp_v1.status(), StatusCode::OK);

    // 4. Folder Rescan: /rest/db/scan?folder=vault_v1 and /api/v1/folders/:id/rescan
    let req_scan_rest = Request::builder()
        .uri("/rest/db/scan?folder=vault_v1")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_scan_rest = router.clone().oneshot(req_scan_rest).await.unwrap();
    assert_eq!(res_scan_rest.status(), StatusCode::OK);

    let req_scan_bad = Request::builder()
        .uri("/rest/db/scan")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_scan_bad = router.clone().oneshot(req_scan_bad).await.unwrap();
    assert_eq!(res_scan_bad.status(), StatusCode::BAD_REQUEST);

    let req_scan_v1 = Request::builder()
        .uri("/api/v1/folders/vault_v1/rescan")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_scan_v1 = router.clone().oneshot(req_scan_v1).await.unwrap();
    assert_eq!(res_scan_v1.status(), StatusCode::OK);

    // 5. Folder Ignores: /rest/db/ignores?folder=vault_v1 and /api/v1/folders/:id/ignores
    let ig_payload_1 = serde_json::to_string(&IgnoresRequest {
        ignore: vec!["*.tmp".into(), ".git/".into()],
    })
    .unwrap();
    let req_ig_v1_set = Request::builder()
        .uri("/api/v1/folders/vault_v1/ignores")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(ig_payload_1))
        .unwrap();
    let res_ig_v1_set = router.clone().oneshot(req_ig_v1_set).await.unwrap();
    assert_eq!(res_ig_v1_set.status(), StatusCode::OK);

    let req_ig_v1_get = Request::builder()
        .uri("/api/v1/folders/vault_v1/ignores")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ig_v1_get = router.clone().oneshot(req_ig_v1_get).await.unwrap();
    assert_eq!(res_ig_v1_get.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ig_v1_get.into_body(), usize::MAX)
        .await
        .unwrap();
    let ig_v1: IgnoresRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(ig_v1.ignore, vec!["*.tmp", ".git/"]);

    // Test Syncthing /rest/db/ignores with query parameter
    let ig_payload_2 = serde_json::to_string(&IgnoresRequest {
        ignore: vec![
            "node_modules/".into(),
            "*.log".into(),
            "(?d).DS_Store".into(),
        ],
    })
    .unwrap();
    let req_ig_rest_set = Request::builder()
        .uri("/rest/db/ignores?folder=vault_v1")
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(ig_payload_2))
        .unwrap();
    let res_ig_rest_set = router.clone().oneshot(req_ig_rest_set).await.unwrap();
    assert_eq!(res_ig_rest_set.status(), StatusCode::OK);

    let req_ig_rest_get = Request::builder()
        .uri("/rest/db/ignores?folder=vault_v1")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ig_rest_get = router.clone().oneshot(req_ig_rest_get).await.unwrap();
    assert_eq!(res_ig_rest_get.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_ig_rest_get.into_body(), usize::MAX)
        .await
        .unwrap();
    let ig_rest: IgnoresRequest = serde_json::from_slice(&body).unwrap();
    assert_eq!(ig_rest.ignore.len(), 3);

    // Negative query test
    let req_ig_bad = Request::builder()
        .uri("/rest/db/ignores")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_ig_bad = router.clone().oneshot(req_ig_bad).await.unwrap();
    assert_eq!(res_ig_bad.status(), StatusCode::BAD_REQUEST);

    // 6. Folder Device Sharing: /api/v1/folders/:id/devices and /api/v1/folders/:id/devices/:device_id
    let req_devs_init = Request::builder()
        .uri("/api/v1/folders/vault_v1/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_devs_init = router.clone().oneshot(req_devs_init).await.unwrap();
    assert_eq!(res_devs_init.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_devs_init.into_body(), usize::MAX)
        .await
        .unwrap();
    let shared_devs: Vec<String> = serde_json::from_slice(&body).unwrap();
    assert_eq!(shared_devs.len(), 0);

    // Share with remote device
    let req_share = Request::builder()
        .uri("/api/v1/folders/vault_v1/devices/REMOTE_PEER_42")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_share = router.clone().oneshot(req_share).await.unwrap();
    assert_eq!(res_share.status(), StatusCode::OK);

    let req_devs_after = Request::builder()
        .uri("/api/v1/folders/vault_v1/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_devs_after = router.clone().oneshot(req_devs_after).await.unwrap();
    let body = axum::body::to_bytes(res_devs_after.into_body(), usize::MAX)
        .await
        .unwrap();
    let shared_devs: Vec<String> = serde_json::from_slice(&body).unwrap();
    assert_eq!(shared_devs, vec!["REMOTE_PEER_42"]);

    // Unshare
    let req_unshare = Request::builder()
        .uri("/api/v1/folders/vault_v1/devices/REMOTE_PEER_42")
        .method("DELETE")
        .body(Body::empty())
        .unwrap();
    let res_unshare = router.clone().oneshot(req_unshare).await.unwrap();
    assert_eq!(res_unshare.status(), StatusCode::OK);

    let req_devs_final = Request::builder()
        .uri("/api/v1/folders/vault_v1/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_devs_final = router.clone().oneshot(req_devs_final).await.unwrap();
    let body = axum::body::to_bytes(res_devs_final.into_body(), usize::MAX)
        .await
        .unwrap();
    let shared_devs: Vec<String> = serde_json::from_slice(&body).unwrap();
    assert_eq!(shared_devs.len(), 0);

    // 7. Folder Pause, Resume, and Delete
    let req_pause = Request::builder()
        .uri("/api/v1/folders/vault_v1/pause")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_pause = router.clone().oneshot(req_pause).await.unwrap();
    assert_eq!(res_pause.status(), StatusCode::OK);
    let f = harness.storage.get_folder("vault_v1").unwrap().unwrap();
    assert!(f.is_paused);

    let req_resume = Request::builder()
        .uri("/api/v1/folders/vault_v1/resume")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_resume = router.clone().oneshot(req_resume).await.unwrap();
    assert_eq!(res_resume.status(), StatusCode::OK);
    let f = harness.storage.get_folder("vault_v1").unwrap().unwrap();
    assert!(!f.is_paused);

    let req_del = Request::builder()
        .uri("/api/v1/folders/vault_v1")
        .method("DELETE")
        .body(Body::empty())
        .unwrap();
    let res_del = router.clone().oneshot(req_del).await.unwrap();
    assert_eq!(res_del.status(), StatusCode::NO_CONTENT);
    assert!(harness.storage.get_folder("vault_v1").unwrap().is_none());
}

// =============================================================================
// TEST 6: CONFLICT ENDPOINTS (DIFF GENERATION, ACCEPT LOCAL/REMOTE/CUSTOM/KEEP_BOTH)
// =============================================================================

#[tokio::test]
async fn folder_actions_recheck_scope_and_preserve_new_edits() {
    let h = TestHarness::new();
    let router = ApiServer::create_router(h.app_state.clone());
    let post = |uri: &str, body: serde_json::Value| {
        router.clone().oneshot(
            Request::builder()
                .uri(uri)
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
    };
    for folder in ["vault", "other"] {
        let root = h.temp_dir.join(folder);
        fs::create_dir_all(&root).unwrap();
        h.storage
            .add_folder(&FolderRecord::new(folder, root.to_string_lossy()))
            .unwrap();
    }
    let stage = |folder, path| h.stage_conflict(folder, path, "base", "local", "remote", "peer");
    let selected = stage("vault", "note.md");
    let changed = stage("vault", "edited.md");
    let other = stage("other", "outside.md");
    fs::write(h.temp_dir.join("vault/edited.md"), "unindexed").unwrap();
    let res = post(
        "/api/v1/resolve-folder-conflicts",
        serde_json::json!({
            "folder_id":"vault", "conflict_ids":[selected, changed, other], "action":"ACCEPT_REMOTE"
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), 128).await.unwrap();
    assert_eq!(&body[..], b"1");
    assert_eq!(h.storage.pending_file_count().unwrap(), 2);
    assert_eq!(
        fs::read_to_string(h.temp_dir.join("vault/note.md")).unwrap(),
        "remote"
    );
    assert_eq!(
        fs::read_to_string(h.temp_dir.join("vault/edited.md")).unwrap(),
        "unindexed"
    );
    assert_eq!(
        fs::read_to_string(h.temp_dir.join("other/outside.md")).unwrap(),
        "local"
    );
    let res = post(
        "/api/v1/conflict-policies",
        serde_json::json!({
            "folder_id":"vault", "policy":"KEEP_BOTH"
        }),
    )
    .await
    .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let res = post(
        "/api/v1/folders",
        serde_json::json!({
            "folder_id":"vault","local_path":h.temp_dir.join("vault"),"is_paused":true
        }),
    )
    .await
    .unwrap();
    assert!(res.status().is_success());
    assert_eq!(
        h.storage
            .get_folder("vault")
            .unwrap()
            .unwrap()
            .conflict_policy,
        "KEEP_BOTH"
    );
    assert_eq!(
        h.storage
            .get_folder("other")
            .unwrap()
            .unwrap()
            .conflict_policy,
        "THREE_WAY_AUTO"
    );
}

#[tokio::test]
async fn test_conflict_endpoints_diff_and_resolution_actions() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    let folder_path = harness.temp_dir.join("conflict_vault");
    fs::create_dir_all(&folder_path).unwrap();

    let folder_id = "conflict_vault";
    harness
        .storage
        .add_folder(&FolderRecord::new(folder_id, folder_path.to_string_lossy()))
        .unwrap();

    // -------------------------------------------------------------------------
    // Phase 1: 3-Way Diff Inspection Endpoints (Base, Local, Remote, Diff)
    // -------------------------------------------------------------------------
    let base_text_1 = "header\nline 2 base\nline 3 base\nfooter\n";
    let local_text_1 = "header\nline 2 edited by local\nline 3 base\nfooter\n";
    let remote_text_1 = "header\nline 2 edited by remote\nline 3 base\nfooter\n";

    let cnf_id_1 = harness.stage_conflict(
        folder_id,
        "diff_test.txt",
        base_text_1,
        local_text_1,
        remote_text_1,
        "remote_worker_01",
    );

    // GET /api/v1/conflicts
    let req = Request::builder()
        .uri("/api/v1/conflicts")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let conflicts: Vec<synapse_core::storage::QuarantineConflict> =
        serde_json::from_slice(&body).unwrap();
    assert_eq!(conflicts.len(), 1);
    assert_eq!(conflicts[0].conflict_id, cnf_id_1);

    // GET /api/v1/conflicts/:id
    let req = Request::builder()
        .uri(format!("/api/v1/conflicts/{}", cnf_id_1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    // GET /api/v1/conflicts/:id/base
    let req = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/base", cnf_id_1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&body), base_text_1);

    // GET /api/v1/conflicts/:id/local
    let req = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/local", cnf_id_1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&body), local_text_1);

    // GET /api/v1/conflicts/:id/remote
    let req = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/remote", cnf_id_1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&body), remote_text_1);

    // GET /api/v1/conflicts/:id/diff (3-Way Diff Generation)
    let req = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/diff", cnf_id_1))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let diff: DiffResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(diff.conflict_id, cnf_id_1);
    assert_eq!(diff.relative_path, "diff_test.txt");
    assert!(diff
        .hunks
        .iter()
        .any(|h| matches!(h.hunk_type, diff3::HunkType::Conflict)));

    // -------------------------------------------------------------------------
    // Phase 2: Action ACCEPT_LOCAL
    // -------------------------------------------------------------------------
    let resolve_req = ResolveRequest {
        action: ResolveAction::AcceptLocal,
        merged_content: None,
    };
    let req_res_local = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id_1))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_res_local = router.clone().oneshot(req_res_local).await.unwrap();
    assert_eq!(res_res_local.status(), StatusCode::OK);

    // Local file on disk remains unchanged
    let on_disk_local = fs::read_to_string(folder_path.join("diff_test.txt")).unwrap();
    assert_eq!(on_disk_local, local_text_1);

    // Conflict is resolved
    let pending_after_local = harness.storage.list_pending_conflicts().unwrap();
    assert_eq!(pending_after_local.len(), 0);

    // -------------------------------------------------------------------------
    // Phase 3: Action ACCEPT_REMOTE
    // -------------------------------------------------------------------------
    let base_text_2 = "item 1\nitem 2\n";
    let local_text_2 = "item 1\nitem 2 local\n";
    let remote_text_2 = "item 1\nitem 2 remote\n";

    let cnf_id_2 = harness.stage_conflict(
        folder_id,
        "remote_test.txt",
        base_text_2,
        local_text_2,
        remote_text_2,
        "remote_worker_02",
    );

    let resolve_req = ResolveRequest {
        action: ResolveAction::AcceptRemote,
        merged_content: None,
    };
    let req_res_remote = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id_2))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_res_remote = router.clone().oneshot(req_res_remote).await.unwrap();
    assert_eq!(res_res_remote.status(), StatusCode::OK);

    // Local file on disk is atomically updated to remote version
    let on_disk_remote = fs::read_to_string(folder_path.join("remote_test.txt")).unwrap();
    assert_eq!(on_disk_remote, remote_text_2);
    assert_eq!(harness.storage.list_pending_conflicts().unwrap().len(), 0);

    // -------------------------------------------------------------------------
    // Phase 4: Action CUSTOM_MERGE
    // -------------------------------------------------------------------------
    let base_text_3 = "alpha\nbeta\n";
    let local_text_3 = "alpha edited by local\nbeta\n";
    let remote_text_3 = "alpha edited by remote\nbeta\n";

    let cnf_id_3 = harness.stage_conflict(
        folder_id,
        "custom_test.txt",
        base_text_3,
        local_text_3,
        remote_text_3,
        "remote_worker_03",
    );

    let custom_solution = "alpha synthesized carefully by human user\nbeta\n";
    let resolve_req = ResolveRequest {
        action: ResolveAction::CustomMerge,
        merged_content: Some(custom_solution.to_string()),
    };
    let req_res_custom = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id_3))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_res_custom = router.clone().oneshot(req_res_custom).await.unwrap();
    assert_eq!(res_res_custom.status(), StatusCode::OK);

    // Disk content updated to synthesized custom merge
    let on_disk_custom = fs::read_to_string(folder_path.join("custom_test.txt")).unwrap();
    assert_eq!(on_disk_custom, custom_solution);

    // Merged file tracked with 2 parents in Merkle DAG
    let custom_file = harness
        .storage
        .get_file(folder_id, "custom_test.txt")
        .unwrap()
        .unwrap();
    let custom_rev = harness
        .storage
        .get_revision(&custom_file.current_revision)
        .unwrap()
        .unwrap();
    assert!(custom_rev.parent_1.is_some());
    assert!(custom_rev.parent_2.is_some());
    assert_eq!(harness.storage.list_pending_conflicts().unwrap().len(), 0);

    // -------------------------------------------------------------------------
    // Phase 5: Action KEEP_BOTH
    // -------------------------------------------------------------------------
    let base_text_4 = "key=value\n";
    let local_text_4 = "key=local_value\n";
    let remote_text_4 = "key=remote_value\n";

    let cnf_id_4 = harness.stage_conflict(
        folder_id,
        "keep_both.txt",
        base_text_4,
        local_text_4,
        remote_text_4,
        "remote_worker_04",
    );

    let resolve_req = ResolveRequest {
        action: ResolveAction::KeepBoth,
        merged_content: None,
    };
    let req_res_both = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id_4))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_res_both = router.clone().oneshot(req_res_both).await.unwrap();
    assert_eq!(res_res_both.status(), StatusCode::OK);

    // Local file keeps local content
    let on_disk_orig = fs::read_to_string(folder_path.join("keep_both.txt")).unwrap();
    assert_eq!(on_disk_orig, local_text_4);

    let conflict = harness.storage.get_conflict(&cnf_id_4).unwrap().unwrap();
    let retained = std::path::Path::new(&conflict.staged_payload_path);
    assert!(retained.starts_with(harness.storage.quarantine_dir()));
    assert_eq!(fs::read_to_string(retained).unwrap(), remote_text_4);
    let working_names: Vec<_> = fs::read_dir(&folder_path)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.file_name())
        .collect();
    assert!(!working_names
        .iter()
        .any(|name| name.to_string_lossy().contains(".conflict-")));
    assert_eq!(harness.storage.list_pending_conflicts().unwrap().len(), 0);
}

// =============================================================================
// TEST 7: WEBSOCKET REAL-TIME EVENT STREAMING & PING/PONG
// =============================================================================

#[tokio::test]
async fn test_websocket_realtime_event_streaming() {
    let harness = TestHarness::new();

    // 1. Synthetic oneshot requests without hyper connection upgrade context trigger 426 Upgrade Required
    // (verifying that both /api/v1/events and /rest/events correctly match the WebSocketUpgrade extractor)
    let router = ApiServer::create_router(harness.app_state.clone());

    let req_ws_v1 = Request::builder()
        .uri("/api/v1/events")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Body::empty())
        .unwrap();
    let res_ws_v1 = router.clone().oneshot(req_ws_v1).await.unwrap();
    assert_eq!(res_ws_v1.status(), StatusCode::UPGRADE_REQUIRED);

    let req_ws_rest = Request::builder()
        .uri("/rest/events")
        .header("connection", "upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("sec-websocket-version", "13")
        .body(Body::empty())
        .unwrap();
    let res_ws_rest = router.clone().oneshot(req_ws_rest).await.unwrap();
    assert_eq!(res_ws_rest.status(), StatusCode::UPGRADE_REQUIRED);

    // 2. Live In-Process WebSocket Streaming Test over TCP
    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
        Ok(listener) => listener,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
        Err(error) => panic!("Bind WebSocket test listener: {error}"),
    };
    let addr = listener.local_addr().unwrap();
    let app = ApiServer::create_router(harness.app_state.clone());

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Connect raw TCP client to test WebSocket frame exchange
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let handshake = format!(
        "GET /api/v1/events HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        addr
    );
    stream.write_all(handshake.as_bytes()).await.unwrap();

    // Read Handshake response
    let mut handshake_res = [0u8; 1024];
    let mut n_total = 0;
    while !String::from_utf8_lossy(&handshake_res[..n_total]).contains("\r\n\r\n") {
        let n = stream.read(&mut handshake_res[n_total..]).await.unwrap();
        if n == 0 {
            break;
        }
        n_total += n;
    }
    let res_str = String::from_utf8_lossy(&handshake_res[..n_total]);
    assert!(res_str.contains("101 Switching Protocols"));
    assert!(res_str.to_lowercase().contains("upgrade: websocket"));

    // Emit a CoreEvent to the broadcast channel
    let test_event = CoreEvent::DevicePaired {
        device_id: "WS_TEST_DEVICE_100".to_string(),
        name: "Remote iPad".to_string(),
    };
    harness.sync_engine.event_sender().send(test_event).unwrap();

    // Read incoming WebSocket Text Frame from server
    let mut frame_buf = [0u8; 1024];
    let read_result =
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut frame_buf)).await;
    let n = read_result
        .expect("Timed out waiting for WebSocket event")
        .unwrap();
    assert!(n >= 2, "Must read at least frame header");

    // Verify WebSocket frame header: 0x81 (FIN=1, Text frame opcode=1)
    assert_eq!(frame_buf[0], 0x81);
    let (payload_start, payload_len) = if (frame_buf[1] & 0x7F) < 126 {
        (2, (frame_buf[1] & 0x7F) as usize)
    } else {
        let len = u16::from_be_bytes([frame_buf[2], frame_buf[3]]) as usize;
        (4, len)
    };
    let payload_str =
        String::from_utf8_lossy(&frame_buf[payload_start..payload_start + payload_len]);
    assert!(
        payload_str.contains("DEVICE_PAIRED"),
        "Expected DEVICE_PAIRED in event payload: {}",
        payload_str
    );
    assert!(payload_str.contains("WS_TEST_DEVICE_100"));

    // Test sending masked "ping" message and receiving "pong" reply
    let mask = [0x5A, 0xA5, 0x12, 0x34];
    let ping_bytes = b"ping";
    let masked_ping: Vec<u8> = ping_bytes
        .iter()
        .enumerate()
        .map(|(i, &b)| b ^ mask[i % 4])
        .collect();
    let mut ping_frame = vec![0x81, 0x84]; // 0x80 (masked) | 4 bytes
    ping_frame.extend_from_slice(&mask);
    ping_frame.extend_from_slice(&masked_ping);
    stream.write_all(&ping_frame).await.unwrap();

    let mut pong_buf = [0u8; 128];
    let pong_result =
        tokio::time::timeout(Duration::from_secs(5), stream.read(&mut pong_buf)).await;
    let n_pong = pong_result
        .expect("Timed out waiting for WebSocket pong")
        .unwrap();
    assert!(n_pong >= 6);
    assert_eq!(pong_buf[0], 0x81); // Text frame
    assert_eq!(pong_buf[1], 4); // Length 4
    assert_eq!(&pong_buf[2..6], b"pong");

    // Also verify /rest/events WebSocket handshake on live server
    let mut stream_rest = tokio::net::TcpStream::connect(addr).await.unwrap();
    let handshake_rest = format!(
        "GET /rest/events HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n",
        addr
    );
    stream_rest
        .write_all(handshake_rest.as_bytes())
        .await
        .unwrap();

    let mut handshake_res_rest = [0u8; 1024];
    let mut n_total_rest = 0;
    while !String::from_utf8_lossy(&handshake_res_rest[..n_total_rest]).contains("\r\n\r\n") {
        let n = stream_rest
            .read(&mut handshake_res_rest[n_total_rest..])
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        n_total_rest += n;
    }
    let res_str_rest = String::from_utf8_lossy(&handshake_res_rest[..n_total_rest]);
    assert!(res_str_rest.contains("101 Switching Protocols"));
    assert!(res_str_rest.to_lowercase().contains("upgrade: websocket"));
}

// =============================================================================
// TEST 9: FORMAL STATE MACHINE ARCHITECTURE (UX, DX, AX ELEVATION)
// =============================================================================

#[tokio::test]
async fn test_state_machine_architecture_ux_dx_ax() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    // -------------------------------------------------------------------------
    // 1. AX Introspection Endpoint (/api/v1/system/statemachines & /rest/*)
    // -------------------------------------------------------------------------
    let req = Request::builder()
        .uri("/api/v1/system/statemachines")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let machines: Vec<synapse_core::state::StateMachineDef> =
        serde_json::from_slice(&body).unwrap();

    assert!(machines.len() >= 5);
    let conflict_sm = machines
        .iter()
        .find(|m| m.machine_id == "conflict_lifecycle")
        .expect("conflict_lifecycle machine must exist");
    assert_eq!(conflict_sm.initial_state, "PENDING");
    assert!(conflict_sm.states.iter().any(|s| s.state == "PENDING"
        && !s.is_terminal
        && s.available_actions.contains(&"ACCEPT_LOCAL".to_string())));
    assert!(conflict_sm
        .states
        .iter()
        .any(|s| s.state == "RESOLVED" && s.is_terminal && s.available_actions.is_empty()));

    // Verify alias route /rest/system/statemachines
    let req_rest = Request::builder()
        .uri("/rest/system/statemachines")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_rest = router.clone().oneshot(req_rest).await.unwrap();
    assert_eq!(res_rest.status(), StatusCode::OK);

    // -------------------------------------------------------------------------
    // 2. Conflict State Machine: Double-Resolution Guard & Affordance Metadata
    // -------------------------------------------------------------------------
    let folder_path = harness.temp_dir.join("sm_test_vault");
    fs::create_dir_all(&folder_path).unwrap();
    let folder_id = "sm_vault";
    harness
        .storage
        .add_folder(&FolderRecord::new(folder_id, folder_path.to_string_lossy()))
        .unwrap();

    let cnf_id = harness.stage_conflict(
        folder_id,
        "guard_test.txt",
        "base v1\n",
        "local v2\n",
        "remote v2\n",
        "peer_author_x",
    );

    // Inspect conflict details - verify affordances (AX)
    let req_det = Request::builder()
        .uri(format!("/api/v1/conflicts/{}", cnf_id))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_det = router.clone().oneshot(req_det).await.unwrap();
    assert_eq!(res_det.status(), StatusCode::OK);
    let det_body = axum::body::to_bytes(res_det.into_body(), usize::MAX)
        .await
        .unwrap();
    let det_json: serde_json::Value = serde_json::from_slice(&det_body).unwrap();
    assert_eq!(det_json["status"], "PENDING");
    assert_eq!(det_json["is_terminal"], false);
    let actions = det_json["available_actions"].as_array().unwrap();
    assert!(actions.iter().any(|a| a == "ACCEPT_LOCAL"));
    assert!(actions.iter().any(|a| a == "ACCEPT_REMOTE"));

    // First resolution: ACCEPT_LOCAL (Legal transition: PENDING -> RESOLVED)
    let resolve_req = ResolveRequest {
        action: ResolveAction::AcceptLocal,
        merged_content: None,
    };
    let req_res = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_res = router.clone().oneshot(req_res).await.unwrap();
    assert_eq!(res_res.status(), StatusCode::OK);

    // Verify conflict is now in terminal RESOLVED state
    let req_det_after = Request::builder()
        .uri(format!("/api/v1/conflicts/{}", cnf_id))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_det_after = router.clone().oneshot(req_det_after).await.unwrap();
    assert_eq!(res_det_after.status(), StatusCode::OK);
    let det_after_body = axum::body::to_bytes(res_det_after.into_body(), usize::MAX)
        .await
        .unwrap();
    let det_after_json: serde_json::Value = serde_json::from_slice(&det_after_body).unwrap();
    assert_eq!(det_after_json["status"], "RESOLVED");
    assert_eq!(det_after_json["is_terminal"], true);
    assert_eq!(
        det_after_json["available_actions"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Second resolution attempt: must be REJECTED by transition guard (UX & DX Safety)
    let req_double_res = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/resolve", cnf_id))
        .method("POST")
        .header("Content-Type", "application/json")
        .body(Body::from(serde_json::to_string(&resolve_req).unwrap()))
        .unwrap();
    let res_double = router.clone().oneshot(req_double_res).await.unwrap();
    assert_eq!(res_double.status(), StatusCode::BAD_REQUEST);
    let err_body = axum::body::to_bytes(res_double.into_body(), usize::MAX)
        .await
        .unwrap();
    let err_str = String::from_utf8_lossy(&err_body);
    assert!(err_str.contains("Invalid state transition"));
    assert!(err_str.contains("RESOLVED"));

    // -------------------------------------------------------------------------
    // 3. Conflict Ignore and Reopen Workflow
    // -------------------------------------------------------------------------
    let cnf_id_2 = harness.stage_conflict(
        folder_id,
        "ignore_test.txt",
        "base orig\n",
        "local mod\n",
        "remote mod\n",
        "peer_author_y",
    );

    // Ignore conflict
    let req_ignore = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/ignore", cnf_id_2))
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_ignore = router.clone().oneshot(req_ignore).await.unwrap();
    assert_eq!(res_ignore.status(), StatusCode::OK);

    let conflict_rec = harness.storage.get_conflict(&cnf_id_2).unwrap().unwrap();
    assert_eq!(conflict_rec.status, "IGNORED");
    assert_eq!(
        conflict_rec.parsed_status(),
        synapse_core::state::ConflictStatus::Ignored
    );

    // Reopen conflict back to PENDING
    let req_reopen = Request::builder()
        .uri(format!("/api/v1/conflicts/{}/reopen", cnf_id_2))
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_reopen = router.clone().oneshot(req_reopen).await.unwrap();
    assert_eq!(res_reopen.status(), StatusCode::OK);

    let conflict_reopened = harness.storage.get_conflict(&cnf_id_2).unwrap().unwrap();
    assert_eq!(conflict_reopened.status, "PENDING");
    assert_eq!(
        conflict_reopened.parsed_status(),
        synapse_core::state::ConflictStatus::Pending
    );

    // -------------------------------------------------------------------------
    // 4. Dynamic Folder & System Sync State
    // -------------------------------------------------------------------------
    let req_status = Request::builder()
        .uri(format!("/api/v1/folders/{}/status", folder_id))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_status = router.clone().oneshot(req_status).await.unwrap();
    assert_eq!(res_status.status(), StatusCode::OK);
    let body_st = axum::body::to_bytes(res_status.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics: FolderStatusMetrics = serde_json::from_slice(&body_st).unwrap();
    assert_eq!(metrics.state, "idle");

    // Manually set folder to scanning
    harness
        .sync_engine
        .set_folder_state(folder_id, synapse_core::state::FolderSyncState::Scanning);
    let req_scanning = Request::builder()
        .uri(format!("/api/v1/folders/{}/status", folder_id))
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_scanning = router.clone().oneshot(req_scanning).await.unwrap();
    let body_sc = axum::body::to_bytes(res_scanning.into_body(), usize::MAX)
        .await
        .unwrap();
    let metrics_sc: FolderStatusMetrics = serde_json::from_slice(&body_sc).unwrap();
    assert_eq!(metrics_sc.state, "scanning");

    // System status dynamically reflects scanning state
    let req_sys = Request::builder()
        .uri("/api/v1/system/status")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_sys = router.clone().oneshot(req_sys).await.unwrap();
    let sys_body = axum::body::to_bytes(res_sys.into_body(), usize::MAX)
        .await
        .unwrap();
    let sys_status: SystemStatusResponse = serde_json::from_slice(&sys_body).unwrap();
    assert_eq!(sys_status.sync_state, "SCANNING");

    // Reset back to idle
    harness
        .sync_engine
        .set_folder_state(folder_id, synapse_core::state::FolderSyncState::Idle);

    // -------------------------------------------------------------------------
    // 5. Swarm Scheduler Chunk State Introspection
    // -------------------------------------------------------------------------
    let mut scheduler =
        synapse_core::p2p::SwarmScheduler::new(synapse_core::p2p::PullOrder::Alphabetical);
    scheduler.register_peer("peer_alpha", vec!["chunk_001"]);
    scheduler.queue_file("test", "f1.bin", 1024, 1, vec!["chunk_001".into()]);

    // Initial state: Pending
    let st1 = scheduler
        .get_chunk_state("chunk_001")
        .expect("chunk_001 must exist");
    assert_eq!(st1, synapse_core::state::ChunkDownloadState::Pending);

    // Scheduled: InFlight
    let assignment = scheduler.schedule_next().expect("assignment must exist");
    assert_eq!(assignment.peer_id, "peer_alpha");
    let st2 = scheduler
        .get_chunk_state("chunk_001")
        .expect("chunk_001 must exist");
    match st2 {
        synapse_core::state::ChunkDownloadState::InFlight { peer_id, .. } => {
            assert_eq!(peer_id, "peer_alpha");
        }
        other => panic!("Expected InFlight, got {:?}", other),
    }

    // Chunk received: Completed
    scheduler.mark_completed("chunk_001");
    let st3 = scheduler
        .get_chunk_state("chunk_001")
        .expect("chunk_001 must exist");
    assert_eq!(st3, synapse_core::state::ChunkDownloadState::Completed);

    // -------------------------------------------------------------------------
    // 6. Relay Session State Transition Verification
    // -------------------------------------------------------------------------
    let mut session = synapse_core::p2p::relay::RelaySession::new(
        "sess_01".into(),
        "dev_a".into(),
        "dev_b".into(),
        "127.0.0.1:443".into(),
    );
    assert_eq!(
        session.state,
        synapse_core::p2p::relay::RelaySessionState::Disconnected
    );

    // Legal transition: Disconnected -> Connecting
    assert!(session
        .transition_to(synapse_core::p2p::relay::RelaySessionState::Connecting)
        .is_ok());
    assert_eq!(
        session.state,
        synapse_core::p2p::relay::RelaySessionState::Connecting
    );

    // Legal transition: Connecting -> Joined
    assert!(session
        .transition_to(synapse_core::p2p::relay::RelaySessionState::Joined)
        .is_ok());

    // Illegal transition: Joined -> Disconnected (invalid jump without Closing)
    assert!(session
        .transition_to(synapse_core::p2p::relay::RelaySessionState::Disconnected)
        .is_err());
    assert_eq!(
        session.state,
        synapse_core::p2p::relay::RelaySessionState::Joined
    );

    // Legal transition: Joined -> Active -> Closed
    assert!(session
        .transition_to(synapse_core::p2p::relay::RelaySessionState::Active)
        .is_ok());
    assert!(session
        .transition_to(synapse_core::p2p::relay::RelaySessionState::Closed)
        .is_ok());
    assert_eq!(
        session.state,
        synapse_core::p2p::relay::RelaySessionState::Closed
    );
}

// =============================================================================
// TEST 10: MOBILE PAIRING DISCOVERY, EVENT BROADCAST & ACCEPTANCE WORKFLOW
// =============================================================================

#[tokio::test]
async fn test_mobile_pairing_event_and_acceptance_workflow() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());
    let mut rx_events = harness.sync_engine.event_sender().subscribe();

    // 1. Simulate mobile peer connecting or broadcasting on local network
    let mobile_id = "MOBILE-DEV-1234-5678";
    let mobile_name = "Pixel 8 Pro";
    let mobile_addr = "192.168.1.150:9190";

    // Stage pending device into storage and broadcast DevicePending event
    let pending_rec = PendingDeviceRecord {
        device_id: mobile_id.into(),
        name: mobile_name.into(),
        address: mobile_addr.into(),
        received_at: chrono::Utc::now().timestamp(),
        cert_pin: None,
    };
    harness.storage.add_pending_device(&pending_rec).unwrap();
    let _ =
        harness
            .sync_engine
            .event_sender()
            .send(synapse_core::conflict::CoreEvent::DevicePending {
                device_id: mobile_id.into(),
                name: mobile_name.into(),
                address: mobile_addr.into(),
            });

    // 2. Verify WebSocket/event bus receives DevicePending event
    let event1 = rx_events
        .recv()
        .await
        .expect("Expected DevicePending event");
    match event1 {
        synapse_core::conflict::CoreEvent::DevicePending {
            device_id,
            name,
            address,
        } => {
            assert_eq!(device_id, mobile_id);
            assert_eq!(name, mobile_name);
            assert_eq!(address, mobile_addr);
        }
        other => panic!("Expected DevicePending, got {:?}", other),
    }

    // 3. Verify pending device is visible via GET /api/v1/cluster/pending/devices
    let req_pending = Request::builder()
        .uri("/api/v1/cluster/pending/devices")
        .method("GET")
        .body(Body::empty())
        .unwrap();
    let res_pending = router.clone().oneshot(req_pending).await.unwrap();
    assert_eq!(res_pending.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res_pending.into_body(), usize::MAX)
        .await
        .unwrap();
    let pending_list: Vec<PendingDeviceRecord> = serde_json::from_slice(&body).unwrap();
    assert_eq!(pending_list.len(), 1);
    assert_eq!(pending_list[0].device_id, mobile_id);

    // 4. Accept pending mobile device via POST /api/v1/cluster/pending/devices/:id/accept
    let accept_uri = format!("/api/v1/cluster/pending/devices/{}/accept", mobile_id);
    let req_accept = Request::builder()
        .uri(&accept_uri)
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_accept = router.clone().oneshot(req_accept).await.unwrap();
    assert_eq!(res_accept.status(), StatusCode::OK);

    // 5. Verify DevicePaired event is broadcasted over the event bus
    let event2 = rx_events.recv().await.expect("Expected DevicePaired event");
    match event2 {
        synapse_core::conflict::CoreEvent::DevicePaired { device_id, name } => {
            assert_eq!(device_id, mobile_id);
            assert_eq!(name, mobile_name);
        }
        other => panic!("Expected DevicePaired, got {:?}", other),
    }

    // 6. Verify device is now active in storage and pending list is cleared
    let devices = harness.storage.list_devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_id, mobile_id);
    assert_eq!(devices[0].name, mobile_name);
    assert!(harness.storage.list_pending_devices().unwrap().is_empty());
}

#[tokio::test]
async fn test_api_auth_token_cors_and_graceful_shutdown() {
    let harness = TestHarness::new();
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);

    let mut secured_state = harness.app_state.clone();
    secured_state.auth_token = Some("super-secret-token".to_string());
    secured_state.shutdown_tx = Some(shutdown_tx);

    let router = ApiServer::create_router(secured_state);

    // 1. /api/v1/system/ping is exempt from auth for liveness checks
    let res_ping = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/ping")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_ping.status(), StatusCode::OK);

    // 2. Protected route without token -> 401 Unauthorized
    let res_unauth = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth.status(), StatusCode::UNAUTHORIZED);

    // 3. Protected route with wrong token -> 401 Unauthorized
    let res_wrong = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .method("GET")
                .header("Authorization", "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_wrong.status(), StatusCode::UNAUTHORIZED);

    // 4. Protected route with Authorization: Bearer -> 200 OK
    let res_bearer = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .method("GET")
                .header("Authorization", "Bearer super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_bearer.status(), StatusCode::OK);

    // 5. Protected route with X-API-Key -> 200 OK
    let res_apikey = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status")
                .method("GET")
                .header("X-API-Key", "super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_apikey.status(), StatusCode::OK);

    // 6. Protected route with ?token= query param (WebSocket compatibility) -> 200 OK
    let res_query = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/status?token=super-secret-token")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_query.status(), StatusCode::OK);

    // 7. CORS allows localhost origin and blocks untrusted external origin
    let res_cors_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/ping")
                .method("GET")
                .header("Origin", "http://localhost:3000")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        res_cors_ok
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:3000")
    );

    let res_cors_blocked = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/ping")
                .method("GET")
                .header("Origin", "https://evil.example.com")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(res_cors_blocked
        .headers()
        .get("access-control-allow-origin")
        .is_none());

    // 8. POST /api/v1/system/shutdown triggers graceful shutdown signal
    assert!(!*shutdown_rx.borrow());
    let res_shutdown = router
        .oneshot(
            Request::builder()
                .uri("/api/v1/system/shutdown")
                .method("POST")
                .header("Authorization", "Bearer super-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_shutdown.status(), StatusCode::OK);
    assert!(*shutdown_rx.borrow());
}

#[tokio::test]
async fn test_system_cas_garbage_collection_endpoints() {
    let harness = TestHarness::new();
    let router = ApiServer::create_router(harness.app_state.clone());

    // 1. Put an orphan chunk directly with ref_count = 0
    let orphan_hash = "dummy_orphan_chunk_001";
    let orphan_data = b"unreferenced temporary block payload";
    harness.storage.put_chunk(orphan_hash, orphan_data).unwrap();
    assert!(harness.storage.get_chunk(orphan_hash).unwrap().is_some());

    // 2. Call POST /api/v1/system/gc
    let req = Request::builder()
        .uri("/api/v1/system/gc")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res = router.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let body = axum::body::to_bytes(res.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let gc_resp: synapse_core::api::GcResponse = serde_json::from_slice(&body).unwrap();
    assert!(gc_resp.success);
    assert!(gc_resp.collected_chunks >= 1);

    // 3. Verify chunk removed from CAS
    assert!(harness.storage.get_chunk(orphan_hash).unwrap().is_none());

    // 4. Test alternate /rest/system/gc route
    let req_rest = Request::builder()
        .uri("/rest/system/gc")
        .method("POST")
        .body(Body::empty())
        .unwrap();
    let res_rest = router.oneshot(req_rest).await.unwrap();
    assert_eq!(res_rest.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_end_to_end_peer_replication_and_deletion_tombstones() {
    use synapse_core::p2p::{NodeIdentity, P2PManager, P2PMessage, TlsIdentity};

    let temp_root = std::env::temp_dir().join(format!("synapse_e2e_{}", uuid::Uuid::new_v4()));
    let home_a = temp_root.join("node_a");
    let home_b = temp_root.join("node_b");
    let sync_dir_a = home_a.join("synced");
    let sync_dir_b = home_b.join("synced");
    fs::create_dir_all(&sync_dir_a).unwrap();
    fs::create_dir_all(&sync_dir_b).unwrap();
    fs::create_dir_all(sync_dir_a.join(".synapse-folder")).unwrap();
    fs::create_dir_all(sync_dir_b.join(".synapse-folder")).unwrap();

    let storage_a = StorageEngine::new(&home_a).unwrap();
    let storage_b = StorageEngine::new(&home_b).unwrap();

    let identity_a = NodeIdentity::load_or_generate(&home_a).unwrap();
    let tls_a = TlsIdentity::load_or_generate(&home_a).unwrap();
    let identity_b = NodeIdentity::load_or_generate(&home_b).unwrap();
    let tls_b = TlsIdentity::load_or_generate(&home_b).unwrap();

    let (tx_a, _) = tokio::sync::broadcast::channel(64);
    let (tx_b, _) = tokio::sync::broadcast::channel(64);

    let conflict_a = Arc::new(ConflictEngine::new(
        storage_a.clone(),
        tx_a.clone(),
        identity_a.device_id.clone(),
    ));
    let sync_engine_a = SyncEngine::new(
        storage_a.clone(),
        conflict_a,
        tx_a.clone(),
        identity_a.device_id.clone(),
    );

    let conflict_b = Arc::new(ConflictEngine::new(
        storage_b.clone(),
        tx_b.clone(),
        identity_b.device_id.clone(),
    ));
    let sync_engine_b = SyncEngine::new(
        storage_b.clone(),
        conflict_b,
        tx_b.clone(),
        identity_b.device_id.clone(),
    );

    let p2p_a = P2PManager::new(
        identity_a.clone(),
        tls_a.clone(),
        "Node-A".into(),
        9871,
        sync_engine_a.clone(),
        Arc::new(AtomicUsize::new(0)),
        tx_a,
    );

    let p2p_b = P2PManager::new(
        identity_b.clone(),
        tls_b.clone(),
        "Node-B".into(),
        9872,
        sync_engine_b.clone(),
        Arc::new(AtomicUsize::new(0)),
        tx_b,
    );

    let folder_id = "test-folder-sync";
    let folder_rec_a = FolderRecord::new(folder_id, sync_dir_a.to_string_lossy());
    let folder_rec_b = FolderRecord::new(folder_id, sync_dir_b.to_string_lossy());
    storage_a.add_folder(&folder_rec_a).unwrap();
    storage_b.add_folder(&folder_rec_b).unwrap();

    // 1. Pair Node A and Node B with certificate pins
    let dev_b_on_a = DeviceRecord {
        device_id: identity_b.device_id.clone(),
        name: "Node-B".into(),
        addresses: vec!["127.0.0.1:9872".into()],
        is_paused: false,
        is_trusted: true,
        introducer: false,
        cert_name: Some(tls_b.certificate_pin()),
        created_at: 100,
    };
    storage_a.add_device(&dev_b_on_a).unwrap();

    let dev_a_on_b = DeviceRecord {
        device_id: identity_a.device_id.clone(),
        name: "Node-A".into(),
        addresses: vec!["127.0.0.1:9871".into()],
        is_paused: false,
        is_trusted: true,
        introducer: false,
        cert_name: Some(tls_a.certificate_pin()),
        created_at: 100,
    };
    storage_b.add_device(&dev_a_on_b).unwrap();

    // 2. Node A creates and indexes a file
    let file_rel = "notes.txt";
    let content = b"Cross-device replication via Synapse Core Merkle DAG!\n";
    fs::write(sync_dir_a.join(file_rel), content).unwrap();
    sync_engine_a.index_folder(folder_id).unwrap();

    // 3. Node B requests Index from Node A
    let index_req = P2PMessage::IndexRequest {
        folder_id: folder_id.into(),
    };
    let index_resp = p2p_a
        .handle_p2p_message(index_req, None)
        .await
        .unwrap()
        .unwrap();

    match index_resp {
        P2PMessage::IndexResponse {
            folder_id: fid,
            files,
            revisions,
            chunk_lists,
        } => {
            assert_eq!(fid, folder_id);
            assert_eq!(files.len(), 1);
            assert_eq!(revisions.len(), 1);

            // Replicate chunks from Node A's CAS into Node B's CAS
            for chunks in chunk_lists.values() {
                for ch in chunks {
                    let chunk_data = storage_a.get_chunk(ch).unwrap().unwrap();
                    storage_b.put_chunk(ch, &chunk_data).unwrap();
                }
            }

            // Apply remote index to Node B
            p2p_b
                .apply_remote_index(
                    folder_id,
                    &files,
                    &revisions,
                    &chunk_lists,
                    None,
                    Some(&identity_a.device_id),
                    None,
                )
                .await
                .unwrap();
        }
        _ => panic!("Expected IndexResponse"),
    }

    // 4. Verify file exists on Node B's disk and in SQLite
    let target_path_b = sync_dir_b.join(file_rel);
    assert!(target_path_b.exists());
    assert_eq!(fs::read(&target_path_b).unwrap(), content);
    let rec_b = storage_b.get_file(folder_id, file_rel).unwrap().unwrap();
    assert!(!rec_b.is_deleted);
    assert_eq!(rec_b.size, content.len() as u64);

    // 5. Node A deletes the file
    fs::remove_file(sync_dir_a.join(file_rel)).unwrap();
    sync_engine_a.index_folder(folder_id).unwrap();
    let rec_a_del = storage_a.get_file(folder_id, file_rel).unwrap().unwrap();
    assert!(
        rec_a_del.is_deleted,
        "Node A should mark file as deleted tombstone"
    );

    // Simulate an index from an older peer that still sends deletion flags.
    // Modern peers exchange acknowledged deletion notices instead.
    assert_ne!(rec_a_del.current_revision, rec_b.current_revision);
    let base = storage_a
        .get_revision(&rec_b.current_revision)
        .unwrap()
        .unwrap();
    let legacy_tombstone = synapse_core::storage::FileRecord {
        is_deleted: true,
        ..rec_b.clone()
    };
    p2p_b
        .apply_remote_index(
            folder_id,
            &[legacy_tombstone],
            &[base],
            &Default::default(),
            None,
            Some(&identity_a.device_id),
            None,
        )
        .await
        .unwrap();

    // 7. Verify deletion propagated to Node B: file removed from disk, tombstone in DB
    assert!(
        !target_path_b.exists(),
        "Target file should be deleted from Node B's disk"
    );
    let rec_b_del = storage_b.get_file(folder_id, file_rel).unwrap().unwrap();
    assert!(
        rec_b_del.is_deleted,
        "Node B should record deletion tombstone in SQLite"
    );
}
