use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::time::Duration;

use reqwest::{Client, StatusCode};
use serde_json::{json, Value};
use synapse_core::p2p::pairing::serve_pairing_relay;
use synapse_core::{SynapseConfig, SynapseCore};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

struct Engine {
    id: String,
    url: String,
    home: PathBuf,
    task: JoinHandle<()>,
    shutdown: tokio::sync::watch::Sender<bool>,
}

impl Engine {
    async fn start(relay: &str, discovery_port: u16, p2p_port: u16) -> Self {
        let home = std::env::temp_dir().join(format!("synapse-relay-{}", uuid::Uuid::new_v4()));
        Self::start_at(home, relay, discovery_port, p2p_port).await
    }

    async fn start_at(home: PathBuf, relay: &str, discovery_port: u16, p2p_port: u16) -> Self {
        let core = SynapseCore::init(SynapseConfig {
            home_dir: home.clone(),
            api_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            p2p_port,
            discovery_port,
            pairing_relay: Some(relay.to_owned()),
            install_signal_handlers: false,
            ..Default::default()
        })
        .unwrap();
        let shutdown = core.shutdown_handle();
        let (ready, listening) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            core.on_ready(move |info| ready.send(info.clone()).unwrap())
                .run()
                .await
                .unwrap();
        });
        let info = tokio::time::timeout(Duration::from_secs(10), listening)
            .await
            .unwrap()
            .unwrap();
        Self {
            id: info.device_id,
            url: info.api_url,
            home,
            task,
            shutdown,
        }
    }

    async fn finish(self) -> PathBuf {
        self.shutdown.send(true).unwrap();
        self.task.await.unwrap();
        self.home
    }
}

async fn list(client: &Client, engine: &Engine, path: &str) -> Vec<Value> {
    client
        .get(format!("{}{path}", engine.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn wait_for_peer(client: &Client, engine: &Engine, path: &str, peer: &Engine) -> Value {
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            if let Some(item) = list(client, engine, path)
                .await
                .into_iter()
                .find(|item| item["device_id"] == peer.id)
            {
                break item;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("peer did not arrive via the relay")
}

#[test]
fn relay_pairs_and_syncs_with_discovery_ports_isolated() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let homes = runtime.block_on(test_relay_pairing());
    drop(runtime);
    for home in homes {
        std::fs::remove_dir_all(home).unwrap();
    }
}

async fn test_relay_pairing() -> [PathBuf; 2] {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let relay = tokio::spawn(serve_pairing_relay(addr));
    let relay_url = format!("http://{addr}");
    let sockets: [_; 4] = std::array::from_fn(|_| UdpSocket::bind("0.0.0.0:0").unwrap());
    let [disc_a, quic_a, disc_b, quic_b] =
        sockets.map(|socket| socket.local_addr().unwrap().port());
    let a = Engine::start(&relay_url, disc_a, quic_a).await;
    let b = Engine::start(&relay_url, disc_b, quic_b).await;
    let client = Client::new();
    let request = "/api/v1/cluster/pairing/requests";
    let pending = "/api/v1/cluster/pending/devices";
    let devices = "/api/v1/devices";
    assert!(list(&client, &a, pending).await.is_empty());
    assert!(list(&client, &b, pending).await.is_empty());

    let submitted = client
        .post(format!("{}{request}", a.url))
        .json(&json!({"device_id": b.id}))
        .send()
        .await
        .unwrap();
    assert_eq!(submitted.status(), StatusCode::ACCEPTED);
    let incoming = wait_for_peer(&client, &b, pending, &a).await;
    assert_eq!(
        incoming["address"], "",
        "request must arrive without a LAN source"
    );
    assert!(list(&client, &a, devices).await.is_empty());
    assert!(list(&client, &b, devices).await.is_empty());
    let unauthorized = client.post(format!("{relay_url}/v1/pairing/inbox"))
        .json(&json!({"device_id": b.id, "at": chrono::Utc::now().timestamp(), "signature": "0".repeat(128)}))
        .send().await.unwrap();
    assert_eq!(unauthorized.status(), StatusCode::UNAUTHORIZED);

    let accepted = client
        .post(format!("{}{pending}/{}/accept", b.url, a.id))
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let sender = wait_for_peer(&client, &b, devices, &a).await;
    let recipient = wait_for_peer(&client, &a, devices, &b).await;
    assert_eq!(sender["is_trusted"], true);
    assert_eq!(recipient["is_trusted"], true);
    assert_eq!(sender["addresses"], json!([]));
    assert_eq!(recipient["addresses"], json!([]));
    assert!(list(&client, &b, pending).await.is_empty());
    tokio::time::timeout(Duration::from_secs(25), async {
        loop {
            let a_online = list(&client, &a, devices).await[0]["online"] == true;
            let b_online = list(&client, &b, devices).await[0]["online"] == true;
            if a_online && b_online {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("relay-only paired devices stayed offline");

    // The pairing recipient can initiate an offer in the opposite direction.
    let reverse = b.home.join("reverse");
    std::fs::create_dir(&reverse).unwrap();
    let original = reverse.join("keep.txt");
    std::fs::write(&original, b"preserve me").unwrap();
    let folder_pending = "/api/v1/cluster/pending/folders";
    client
        .post(format!("{}/api/v1/folders", b.url))
        .json(&json!({"folder_id":"reverse","local_path":reverse,"shared_devices":[a.id]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let incoming = wait_for_peer(&client, &a, folder_pending, &b).await;
    assert_eq!(incoming["folder_id"], "reverse");
    assert_eq!(list(&client, &b, "/api/v1/folders").await.len(), 1);
    client
        .post(format!("{}{folder_pending}/reverse/reject", a.url))
        .json(&json!({"device_id":b.id}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(25), async {
        while !list(&client, &b, "/api/v1/folders").await.is_empty() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("decline did not reach the sender");
    assert!(list(&client, &a, folder_pending).await.is_empty());
    assert_eq!(std::fs::read(original).unwrap(), b"preserve me");

    let a_folder = a.home.join("share");
    std::fs::create_dir(&a_folder).unwrap();
    // Exercise watchers whose event paths differ from the configured alias.
    #[cfg(unix)]
    let a_folder = {
        let alias = a.home.join("share-link");
        std::os::unix::fs::symlink(&a_folder, &alias).unwrap();
        alias
    };
    let b_folder = b.home.join("share");
    let shared_file = a_folder.join("before-accept.txt");
    std::fs::write(&shared_file, b"already on the sender").unwrap();
    client
        .post(format!("{}/api/v1/folders", a.url))
        .json(&json!({"folder_id": "relay-test", "local_path": a_folder, "shared_devices": [b.id]}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let offer = wait_for_peer(&client, &b, folder_pending, &a).await;
    assert_eq!(offer["folder_id"], "relay-test");
    assert_eq!(offer["folder_label"], "relay-test");
    assert!(list(&client, &b, "/api/v1/folders").await.is_empty());
    assert!(!b_folder.exists());
    client
        .post(format!("{}{folder_pending}/relay-test/accept", b.url))
        .json(&json!({"device_id": a.id, "local_path": b_folder}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert!(list(&client, &b, folder_pending).await.is_empty());
    tokio::time::timeout(Duration::from_secs(20), async {
        loop {
            if std::fs::read(b_folder.join("before-accept.txt"))
                .is_ok_and(|bytes| bytes == b"already on the sender")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("initial folder content did not arrive after approval");

    // Pause one side of an already syncing pair. No further write or rescan
    // should be required after resume to recover the missed change.
    for (resource, name) in [
        ("folders/relay-test".to_string(), "folder-paused.txt"),
        (format!("devices/{}", a.id), "peer-paused.txt"),
    ] {
        let url = format!("{}/api/v1/{resource}", b.url);
        client
            .post(format!("{url}/pause"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        std::fs::write(a_folder.join(name), b"delayed").unwrap();
        client
            .post(format!("{}/api/v1/folders/relay-test/rescan", a.url))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(
            !b_folder.join(name).exists(),
            "received {name} while paused"
        );
        client
            .post(format!("{url}/resume"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(30), async {
            while std::fs::read(b_folder.join(name)).ok().as_deref() != Some(b"delayed") {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
        .await
        .expect("missed file did not arrive after resume");
    }

    for (origin, from, to, file, bytes) in [
        (
            &a,
            &a_folder,
            &b_folder,
            "from-windows.txt",
            b"relay carried the first file".as_slice(),
        ),
        (
            &b,
            &b_folder,
            &a_folder,
            "return.txt",
            b"relay carried the return file".as_slice(),
        ),
    ] {
        std::fs::write(from.join(file), bytes).unwrap();
        client
            .post(format!("{}/api/v1/folders/relay-test/rescan", origin.url))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                if std::fs::read(to.join(file)).is_ok_and(|saved| saved == bytes) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("file did not sync over the local relay");
    }

    let merge_name = "offline-edits.md";
    let base = b"first
separator
last
";
    std::fs::write(a_folder.join(merge_name), base).unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while std::fs::read(b_folder.join(merge_name)).ok().as_deref() != Some(base) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the common ancestor did not sync");

    for (engine, peer) in [(&a, &b), (&b, &a)] {
        client
            .post(format!("{}/api/v1/devices/{}/pause", engine.url, peer.id))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    for (engine, path, bytes) in [
        (
            &a,
            &a_folder,
            b"desktop draft
separator
last
"
            .as_slice(),
        ),
        (
            &a,
            &a_folder,
            b"desktop updated
separator
last
"
            .as_slice(),
        ),
        (
            &b,
            &b_folder,
            b"first
separator
mobile edit
"
            .as_slice(),
        ),
    ] {
        let db = synapse_core::storage::StorageEngine::new(&engine.home).unwrap();
        std::fs::write(path.join(merge_name), bytes).unwrap();
        client
            .post(format!("{}/api/v1/folders/relay-test/rescan", engine.url))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let file = db.get_file("relay-test", merge_name).unwrap().unwrap();
                if db
                    .read_file_from_revision(&file.current_revision)
                    .ok()
                    .as_deref()
                    == Some(bytes)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("offline edit was not recorded");
    }

    for (engine, peer) in [(&a, &b), (&b, &a)] {
        client
            .post(format!("{}/api/v1/devices/{}/resume", engine.url, peer.id))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    // No new writes after resume. Catch-up must reconcile missed notices itself.
    let merged = b"desktop updated
separator
mobile edit
";
    {
        // The atomic rename is visible before the new head is committed in SQLite.
        // Require both peers to converge on the merged payload and its two parents.
        let db = synapse_core::storage::StorageEngine::new(&b.home).unwrap();
        tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                let file = db.get_file("relay-test", merge_name).unwrap().unwrap();
                let head = db.get_revision(&file.current_revision).unwrap().unwrap();
                if head.parent_1.is_some()
                    && head.parent_2.is_some()
                    && db.read_file_from_revision(&file.current_revision).unwrap() == merged
                    && std::fs::read(b_folder.join(merge_name)).ok().as_deref() == Some(merged)
                    && std::fs::read(a_folder.join(merge_name)).ok().as_deref() == Some(merged)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .expect("both peers must converge on the committed two-parent merge");
    }
    assert!(list(&client, &b, "/api/v1/conflicts").await.is_empty());

    // Take the receiver offline, delete two files, and restart the sender
    // before reconnecting. An edit made while offline must survive.
    let b_home = b.finish().await;
    let offline_head = || {
        synapse_core::storage::StorageEngine::new(&b_home)
            .unwrap()
            .get_file("relay-test", "return.txt")
            .unwrap()
            .unwrap()
            .current_revision
    };
    let before_edit = offline_head();
    std::fs::write(b_folder.join("return.txt"), b"edited while offline").unwrap();
    for name in ["from-windows.txt", "return.txt"] {
        std::fs::remove_file(a_folder.join(name)).unwrap();
    }
    client
        .post(format!("{}/api/v1/folders/relay-test/rescan", a.url))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if list(&client, &a, "/api/v1/recoveries").await.len() == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("deletions were not persisted before restart");

    let a = Engine::start_at(a.finish().await, &relay_url, disc_a, quic_a).await;
    assert_eq!(
        offline_head(),
        before_edit,
        "a stopped watcher indexed the offline edit"
    );
    let b = Engine::start_at(b_home, &relay_url, disc_b, quic_b).await;
    let restored_path = b_folder.join("from-windows.txt");
    let edited_path = b_folder.join("return.txt");
    let (recovery, conflict) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let recovery = list(&client, &b, "/api/v1/recoveries")
                .await
                .into_iter()
                .find(|row| row["relative_path"] == "from-windows.txt");
            let conflict = list(&client, &b, "/api/v1/conflicts")
                .await
                .into_iter()
                .find(|row| row["relative_path"] == "return.txt");
            if let (Some(recovery), Some(conflict)) = (recovery, conflict) {
                break (recovery, conflict);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("offline deletion did not replay after restart");
    assert!(!restored_path.exists());
    assert_eq!(
        std::fs::read(&edited_path).unwrap(),
        b"edited while offline"
    );
    assert_eq!(conflict["remote_deleted"], true);
    let undo_url = format!(
        "{}/api/v1/recoveries/{}/undo",
        b.url,
        recovery["id"].as_str().unwrap()
    );
    assert_eq!(
        client.post(&undo_url).send().await.unwrap().status(),
        StatusCode::OK,
    );
    assert_eq!(
        client.post(&undo_url).send().await.unwrap().status(),
        StatusCode::CONFLICT,
    );
    assert_eq!(
        std::fs::read(&restored_path).unwrap(),
        b"relay carried the first file"
    );

    client
        .post(format!(
            "{}/api/v1/conflicts/{}/resolve",
            b.url,
            conflict["conflict_id"].as_str().unwrap()
        ))
        .json(&json!({"action": "ACCEPT_LOCAL"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        while std::fs::read(a_folder.join("return.txt")).ok().as_deref()
            != Some(b"edited while offline")
            || std::fs::read(a_folder.join("from-windows.txt"))
                .ok()
                .as_deref()
                != Some(b"relay carried the first file")
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("restored revisions did not sync back to the deleting peer");
    assert!(std::fs::read_dir(&b_folder).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains("sync-conflict")
    }));

    let removed = client
        .delete(format!("{}/rest/config/folders/relay-test", a.url))
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), StatusCode::NO_CONTENT);
    assert!(list(&client, &a, "/api/v1/folders").await.is_empty());
    assert_eq!(
        std::fs::read(shared_file).unwrap(),
        b"already on the sender"
    );
    assert!(b_folder.join("before-accept.txt").is_file());

    let homes = [a.finish().await, b.finish().await];
    relay.abort();
    homes
}
