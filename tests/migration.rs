//! Umzug über MCP: `migration_export` → `GET /api/migration/<token>` (tar.gz) →
//! `migration_import` auf einer zweiten Instanz → Übernahme beim (simulierten) Neustart.

mod common;

use common::{login_as, post};
use nrzdns_types::McpToken;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use std::io::Read;

async fn tool(client: &Client, token: &str, name: &str, args: Value) -> (Value, bool) {
    let res = client
        .post("/mcp")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {token}")))
        .body(
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": { "name": name, "arguments": args } })
            .to_string(),
        )
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Ok);
    let v: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
    let r = &v["result"];
    let text = r["content"][0]["text"].as_str().unwrap_or_default();
    let parsed = serde_json::from_str(text).unwrap_or(Value::String(text.into()));
    (parsed, r["isError"].as_bool().unwrap_or(false))
}

async fn token(client: &Client, allow_changes: bool) -> String {
    let (s, v) = post(
        client,
        "/api/v1/settings/mcp/tokens",
        json!({ "name": "Umzug", "allowChanges": allow_changes }),
    )
    .await;
    assert_eq!(s, Status::Ok, "{v}");
    serde_json::from_value::<McpToken>(v).unwrap().token
}

/// Liefert `body` genau einmal per HTTP aus (für migration_import); prüft den Bearer.
async fn serve_once(body: Vec<u8>, bearer: &'static str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let mut req = Vec::new();
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        let ok = String::from_utf8_lossy(&req)
            .to_ascii_lowercase()
            .contains(&format!("authorization: bearer {bearer}").to_ascii_lowercase());
        let head = if ok {
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
        } else {
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into()
        };
        sock.write_all(head.as_bytes()).await.unwrap();
        if ok {
            sock.write_all(&body).await.unwrap();
        }
        sock.shutdown().await.ok();
    });
    format!("http://{addr}/api/migration/x")
}

#[rocket::async_test]
async fn export_import_and_swap_on_start() {
    // Quelle: Regel anlegen, Token mit Änderungsrecht, Datei im Datenordner
    let (source, src_dir) = common::client().await;
    login_as(&source, "admin", true).await;
    let src_token = token(&source, true).await;
    let (_, err) = tool(
        &source,
        &src_token,
        "add_rule",
        json!({ "list": "blocked", "domain": "umzug.example.com" }),
    )
    .await;
    assert!(!err);
    std::fs::create_dir_all(src_dir.path().join("tls")).unwrap();
    std::fs::write(src_dir.path().join("tls/cert.pem"), "PEM").unwrap();
    std::fs::write(src_dir.path().join("dns.sock.lock"), "x").unwrap();

    // Nur lesende Tokens kennen die Werkzeuge nicht
    let ro = token(&source, false).await;
    let (msg, err) = tool(&source, &ro, "migration_export", json!({})).await;
    assert!(err, "{msg}");

    let (offer, err) = tool(&source, &src_token, "migration_export", json!({})).await;
    assert!(!err, "{offer}");
    assert_eq!(offer["format"], "nrz-migration/1");
    assert_eq!(offer["app"], "nrznetwork");
    assert_eq!(offer["version"], nrzdns::VERSION);
    assert_eq!(offer["expires_in"], 900);
    assert!(offer["size_bytes"].as_u64().unwrap() > 0);
    let path = offer["download_path"].as_str().unwrap().to_string();
    assert!(path.starts_with("/api/migration/") && path.len() >= "/api/migration/".len() + 32);

    assert_eq!(
        source
            .get("/api/migration/unbekannt")
            .dispatch()
            .await
            .status(),
        Status::NotFound
    );
    // Ohne Sitzung abrufbar, mehrfach
    common::logout(&source).await;
    let _ = source
        .get(path.as_str())
        .dispatch()
        .await
        .into_bytes()
        .await;
    let res = source.get(path.as_str()).dispatch().await;
    assert_eq!(res.status(), Status::Ok);
    assert_eq!(
        res.content_type(),
        Some(ContentType::new("application", "gzip"))
    );
    let archive = res.into_bytes().await.unwrap();

    // Inhalt prüfen
    let mut names = Vec::new();
    let mut manifest = String::new();
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(archive.as_slice()));
    for e in tar.entries().unwrap() {
        let mut e = e.unwrap();
        let name = e.path().unwrap().to_string_lossy().into_owned();
        if name == "nrz-migration.json" {
            e.read_to_string(&mut manifest).unwrap();
        }
        names.push(name);
    }
    assert!(names.contains(&"nrzdns.db".to_string()), "{names:?}");
    assert!(names.contains(&"tls/cert.pem".to_string()), "{names:?}");
    assert!(!names.iter().any(|n| n.ends_with("-wal")
        || n.ends_with("-shm")
        || n.starts_with(".migration")
        || n.ends_with(".lock")));
    let m: Value = serde_json::from_str(&manifest).unwrap();
    assert_eq!(m["format"], "nrz-migration/1");
    assert_eq!(m["app"], "nrznetwork");
    assert!(m["created"].as_i64().unwrap() > 0);
    // Keine Reste in .migration/tmp
    let tmp = src_dir.path().join(".migration/tmp");
    assert!(std::fs::read_dir(&tmp).map(|d| d.count()).unwrap_or(0) == 0);

    // Ziel: importieren
    let (target, dst_dir) = common::client().await;
    login_as(&target, "chef", true).await;
    let dst_token = token(&target, true).await;
    let (msg, err) = tool(
        &target,
        &dst_token,
        "migration_import",
        json!({ "url": "ftp://x/y" }),
    )
    .await;
    assert!(err, "{msg}");
    let url = serve_once(archive.clone(), "geheim").await;
    let (summary, err) = tool(
        &target,
        &dst_token,
        "migration_import",
        json!({ "url": url, "bearer": "geheim" }),
    )
    .await;
    assert!(!err, "{summary}");
    assert_eq!(summary["app"], "nrznetwork");
    assert_eq!(summary["restart"], true);
    assert!(summary["files"].as_u64().unwrap() >= 2);
    assert!(dst_dir
        .path()
        .join(".migration/incoming/nrzdns.db")
        .is_file());
    assert!(dst_dir.path().join(".migration/incoming.ready").is_file());
    common::pool(&target).close().await;
    drop(target);

    // „Neustart“: übernimmt die Daten der Quelle samt deren Tokens
    let rocket = nrzdns::build_with(common::figment(&dst_dir)).await.unwrap();
    let target = Client::tracked(rocket).await.unwrap();
    assert!(!dst_dir.path().join(".migration/incoming").exists());
    assert!(!dst_dir.path().join(".migration/incoming.ready").exists());
    assert_eq!(
        std::fs::read_to_string(dst_dir.path().join("tls/cert.pem")).unwrap(),
        "PEM"
    );
    let backups: Vec<_> = std::fs::read_dir(dst_dir.path().join(".migration"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("backup-"))
        .collect();
    assert_eq!(backups.len(), 1);
    assert!(backups[0].path().join("nrzdns.db").is_file());

    let (rules, err) = tool(
        &target,
        &src_token,
        "list_rules",
        json!({ "list": "blocked" }),
    )
    .await;
    assert!(!err, "{rules}");
    assert!(rules.to_string().contains("umzug.example.com"), "{rules}");
    // Das Token des Ziels gilt nicht mehr
    let res = target
        .post("/mcp")
        .header(ContentType::JSON)
        .header(Header::new("Authorization", format!("Bearer {dst_token}")))
        .body(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string())
        .dispatch()
        .await;
    assert_eq!(res.status(), Status::Unauthorized);
}
