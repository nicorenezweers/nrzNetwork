//! Umzug auf eine andere nrzNetwork-Instanz (z. B. die Engine in nrzOS): der ganze Datenordner
//! als tar.gz – Datenbank (Zonen, Regeln, Sperrlisten, Einstellungen, Konten, MCP-Tokens,
//! Proxy, Zertifikate, Integrationen, Abfrageprotokoll …), zwischengespeicherte Sperrlisten,
//! Zertifikatsdateien und Komponenten.
//!
//! * **Export** (`migration_export` über MCP): legt ein Einmal-Token an (15 Minuten gültig,
//!   beliebig oft abrufbar, nur im Speicher). `GET /api/migration/<token>` baut dann das Archiv:
//!   die Datenbank als konsistente Kopie (`VACUUM INTO`, ohne `-wal`/`-shm`), dazu alle übrigen
//!   Dateien ausser `.migration/`, Zwischendateien, Sockets und Sperrdateien, und an der Wurzel
//!   `nrz-migration.json`. Das Archiv entsteht in `.migration/tmp/` und wird gestreamt.
//! * **Import** (`migration_import`): Archiv herunterladen, prüfen, nach
//!   `.migration/incoming/` entpacken, Marke `.migration/incoming.ready` schreiben – danach
//!   beendet sich der Prozess (Code 75) und der Supervisor startet ihn neu.
//! * **Beim Start** (vor dem Öffnen der Datenbank, [`apply_pending`]): liegt ein fertiger
//!   Import bereit, wandert der bisherige Inhalt nach `.migration/backup-<Unix-Zeit>/` und der
//!   neue an seine Stelle.

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Kennung des Archivformats.
pub const FORMAT: &str = "nrz-migration/1";
/// Kennung der Anwendung im Archiv.
pub const APP: &str = "nrznetwork";
/// So lange gilt ein Download-Token (Sekunden).
pub const EXPIRES_SECS: u64 = 900;
/// Pfad des Downloads (gefolgt vom Token).
pub const DOWNLOAD_PATH: &str = "/api/migration/";
/// Exit-Code nach einem Import: der Supervisor (Docker, nrzOS) startet neu.
pub const RESTART_EXIT_CODE: i32 = 75;

/// Ordner für Umzüge im Datenordner (selbst nie Teil eines Exports).
const DIR: &str = ".migration";
/// Beschreibung an der Wurzel des Archivs.
pub const MANIFEST: &str = "nrz-migration.json";
/// Marke: `.migration/incoming/` ist vollständig.
const READY: &str = "incoming.ready";

/// Inhalt von `nrz-migration.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub format: String,
    pub app: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub created: i64,
}

impl Manifest {
    fn current() -> Self {
        Manifest {
            format: FORMAT.into(),
            app: APP.into(),
            version: crate::VERSION.into(),
            created: crate::db::now(),
        }
    }
}

/// Offene Download-Tokens (nur im Speicher).
#[derive(Default)]
pub struct MigrationState {
    downloads: Mutex<HashMap<String, Instant>>,
}

impl MigrationState {
    /// Neues Download-Token (43 Zeichen, URL-sicher), [`EXPIRES_SECS`] gültig.
    pub fn offer(&self) -> String {
        let token = crate::auth::session::new_token();
        let mut d = self.downloads.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        d.retain(|_, until| *until > now);
        d.insert(token.clone(), now + Duration::from_secs(EXPIRES_SECS));
        token
    }

    /// Gilt das Token (noch)? Mehrfach abrufbar, bis es abläuft.
    pub fn valid(&self, token: &str) -> bool {
        let mut d = self.downloads.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        d.retain(|_, until| *until > now);
        d.contains_key(token)
    }
}

fn migration_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(DIR)
}

fn tmp_dir(data_dir: &Path) -> PathBuf {
    migration_dir(data_dir).join("tmp")
}

fn random_id() -> String {
    hex::encode(rand::random::<[u8; 8]>())
}

/// Zwischen-, Sperr- und Socket-Dateien, die nicht mitwandern.
fn transient(name: &str) -> bool {
    name.starts_with(".tmp")
        || [".tmp", ".part", ".lock", ".pid", ".sock", ".socket", "~"]
            .iter()
            .any(|s| name.ends_with(s))
}

/// Gehört der Eintrag an der Wurzel des Datenordners nicht ins Archiv?
fn skip_top(name: &str, db_name: &str) -> bool {
    name == DIR
        || name == MANIFEST
        || name == db_name
        || ["-wal", "-shm", "-journal"]
            .iter()
            .any(|s| name == format!("{db_name}{s}"))
}

/// Alle Dateien und Ordner für das Archiv (Ordner vor ihrem Inhalt), ohne die Datenbank.
/// Symlinks, Sockets und Ähnliches bleiben draussen.
fn collect(data_dir: &Path, db_name: &str) -> io::Result<Vec<(PathBuf, PathBuf, u64)>> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let dir = data_dir.join(&rel);
        let mut entries: Vec<_> = match std::fs::read_dir(&dir) {
            Ok(r) => r.filter_map(Result::ok).collect(),
            Err(e) if e.kind() == io::ErrorKind::NotFound && !rel.as_os_str().is_empty() => {
                continue
            }
            Err(e) => return Err(e),
        };
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name();
            let Some(name_str) = name.to_str() else {
                tracing::warn!("Umzug: Name nicht UTF-8, übersprungen: {:?}", e.path());
                continue;
            };
            if (rel.as_os_str().is_empty() && skip_top(name_str, db_name)) || transient(name_str) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(e.path()) else {
                continue;
            };
            let rel_path = rel.join(&name);
            if meta.is_dir() {
                out.push((e.path(), rel_path.clone(), 0));
                stack.push(rel_path);
            } else if meta.is_file() {
                out.push((e.path(), rel_path, meta.len()));
            } else if meta.file_type().is_symlink() {
                tracing::warn!(
                    "Umzug: symbolischer Link übersprungen: {}",
                    rel_path.display()
                );
            }
        }
    }
    Ok(out)
}

fn db_name(database: &Path) -> String {
    database
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("nrzdns.db")
        .to_string()
}

/// Ungefähre Grösse des Exports (unkomprimiert): Datenbank samt WAL plus alle Dateien.
pub fn size_estimate(data_dir: &Path, database: &Path) -> u64 {
    let name = db_name(database);
    let files: u64 = collect(data_dir, &name)
        .map(|v| v.iter().map(|(_, _, s)| s).sum())
        .unwrap_or(0);
    let db: u64 = ["", "-wal"]
        .iter()
        .filter_map(|s| std::fs::metadata(format!("{}{s}", database.display())).ok())
        .map(|m| m.len())
        .sum();
    files + db
}

/// Antwort von `migration_export`: Download vorbereiten.
pub fn offer(state: &MigrationState, data_dir: &Path, database: &Path) -> Value {
    let token = state.offer();
    tracing::info!("Umzug: Export vorbereitet (Download {EXPIRES_SECS} s gültig)");
    json!({
        "format": FORMAT,
        "app": APP,
        "version": crate::VERSION,
        "download_path": format!("{DOWNLOAD_PATH}{token}"),
        "expires_in": EXPIRES_SECS,
        "size_bytes": size_estimate(data_dir, database),
    })
}

/// Fertiges Archiv zum Streamen.
pub struct ExportFile {
    pub file: tokio::fs::File,
    pub len: u64,
}

/// Archiv bauen: Datenbank per `VACUUM INTO`, dann tar.gz in `.migration/tmp/`. Die Datei ist
/// beim Zurückgeben schon gelöscht (der offene Handle liest weiter), es bleibt nichts liegen.
pub async fn export(
    pool: &sqlx::SqlitePool,
    data_dir: &Path,
    database: &Path,
) -> AppResult<ExportFile> {
    let tmp = tmp_dir(data_dir);
    tokio::fs::create_dir_all(&tmp).await?;
    let id = random_id();
    let snapshot = tmp.join(format!("export-{id}.db"));
    let archive = tmp.join(format!("export-{id}.tar.gz"));
    let result = async {
        sqlx::query("VACUUM INTO ?")
            .bind(snapshot.to_string_lossy().into_owned())
            .execute(pool)
            .await?;
        let (dir, db, snap, arch) = (
            data_dir.to_path_buf(),
            db_name(database),
            snapshot.clone(),
            archive.clone(),
        );
        tokio::task::spawn_blocking(move || write_archive(&dir, &db, &snap, &arch))
            .await
            .map_err(|e| AppError::Config(format!("Umzug: Export abgebrochen: {e}")))??;
        let file = tokio::fs::File::open(&archive).await?;
        let len = file.metadata().await?.len();
        Ok::<_, AppError>(ExportFile { file, len })
    }
    .await;
    let _ = tokio::fs::remove_file(&snapshot).await;
    // Unter Unix liest der offene Handle weiter; sonst räumt der nächste Start auf.
    let _ = tokio::fs::remove_file(&archive).await;
    if let Ok(f) = &result {
        tracing::info!("Umzug: Export heruntergeladen ({} Bytes)", f.len);
    }
    result
}

fn write_archive(
    data_dir: &Path,
    db_name: &str,
    snapshot: &Path,
    archive: &Path,
) -> io::Result<()> {
    let file = std::fs::File::create(archive)?;
    let gz = flate2::write::GzEncoder::new(io::BufWriter::new(file), flate2::Compression::fast());
    let mut tar = tar::Builder::new(gz);
    tar.follow_symlinks(false);

    let manifest = serde_json::to_vec_pretty(&Manifest::current()).map_err(io::Error::other)?;
    let mut header = tar::Header::new_gnu();
    header.set_size(manifest.len() as u64);
    header.set_mode(0o644);
    header.set_mtime(crate::db::now().max(0) as u64);
    header.set_entry_type(tar::EntryType::Regular);
    tar.append_data(&mut header, MANIFEST, manifest.as_slice())?;
    tar.append_path_with_name(snapshot, db_name)?;

    for (abs, rel, _) in collect(data_dir, db_name)? {
        let r = if abs.is_dir() {
            tar.append_dir(&rel, &abs)
        } else {
            tar.append_path_with_name(&abs, &rel)
        };
        match r {
            Ok(()) => {}
            // Inzwischen gelöscht (z. B. eine Sperrliste wird gerade ersetzt)
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", rel.display()))),
        }
    }
    let mut w = tar.into_inner()?.finish()?;
    w.flush()?;
    w.into_inner().map_err(|e| e.into_error())?.sync_all()
}

/// Ergebnis eines Imports.
#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub format: String,
    pub app: String,
    /// Fassung der Quelle.
    pub version: String,
    /// Wann die Quelle das Archiv erstellt hat (Unix-Sekunden).
    pub created: i64,
    pub files: u64,
    pub bytes: u64,
    /// Der Prozess beendet sich gleich (Code 75) und übernimmt die Daten beim Neustart.
    pub restart: bool,
}

/// Archiv von `url` holen, prüfen und als fertigen Import nach `.migration/incoming/` legen.
/// Übernommen wird es erst beim nächsten Start ([`apply_pending`]).
pub async fn import(
    data_dir: &Path,
    database: &Path,
    url: &str,
    bearer: Option<&str>,
) -> AppResult<ImportSummary> {
    let url = reqwest::Url::parse(url.trim())
        .ok()
        .filter(|u| matches!(u.scheme(), "http" | "https"))
        .ok_or_else(|| AppError::bad("url: http(s)-Adresse eines Umzugsarchivs angeben."))?;
    let mig = migration_dir(data_dir);
    let tmp = tmp_dir(data_dir);
    tokio::fs::create_dir_all(&tmp).await?;
    let id = random_id();
    let download = tmp.join(format!("import-{id}.tar.gz"));
    let staging = tmp.join(format!("incoming-{id}"));

    let result = async {
        let bytes = fetch(&url, bearer, &download).await?;
        tracing::info!("Umzug: Archiv geladen ({bytes} Bytes), entpacke");
        let (src, dst) = (download.clone(), staging.clone());
        let (files, size) = tokio::task::spawn_blocking(move || extract(&src, &dst))
            .await
            .map_err(|e| AppError::Config(format!("Umzug: Entpacken abgebrochen: {e}")))??;
        let _ = tokio::fs::remove_file(&download).await;
        let manifest = check_manifest(&staging.join(MANIFEST)).await?;
        check_database(&staging.join(db_name(database))).await?;
        // Ein älterer, nicht übernommener Import wird ersetzt
        let incoming = mig.join("incoming");
        let _ = tokio::fs::remove_file(mig.join(READY)).await;
        if tokio::fs::try_exists(&incoming).await.unwrap_or(false) {
            tokio::fs::remove_dir_all(&incoming).await?;
        }
        tokio::fs::rename(&staging, &incoming).await?;
        tokio::fs::write(
            mig.join(READY),
            serde_json::to_vec(&json!({ "ready": crate::db::now(), "manifest": manifest }))
                .unwrap_or_default(),
        )
        .await?;
        Ok::<_, AppError>(ImportSummary {
            format: manifest.format,
            app: manifest.app,
            version: manifest.version,
            created: manifest.created,
            files,
            bytes: size,
            restart: true,
        })
    }
    .await;
    if result.is_err() {
        let _ = tokio::fs::remove_file(&download).await;
        let _ = tokio::fs::remove_dir_all(&staging).await;
    }
    if let Ok(s) = &result {
        tracing::warn!(
            "Umzug: Import von nrzNetwork {} bereit ({} Dateien, {} Bytes) – wird beim Neustart übernommen",
            s.version,
            s.files,
            s.bytes
        );
    }
    result
}

async fn fetch(url: &reqwest::Url, bearer: Option<&str>, to: &Path) -> AppResult<u64> {
    use tokio::io::AsyncWriteExt;
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        .user_agent(concat!("nrzNetwork/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| AppError::Config(format!("HTTP-Client: {e}")))?;
    let mut req = client.get(url.clone());
    if let Some(b) = bearer.map(str::trim).filter(|b| !b.is_empty()) {
        req = req.bearer_auth(b);
    }
    let mut res = req
        .send()
        .await
        .map_err(|e| AppError::BadGateway(format!("Umzug: Download fehlgeschlagen: {e}")))?;
    if !res.status().is_success() {
        return Err(AppError::BadGateway(format!(
            "Umzug: Download fehlgeschlagen: HTTP {}",
            res.status()
        )));
    }
    let mut file = tokio::fs::File::create(to).await?;
    let mut total = 0u64;
    while let Some(chunk) = res
        .chunk()
        .await
        .map_err(|e| AppError::BadGateway(format!("Umzug: Download abgebrochen: {e}")))?
    {
        total += chunk.len() as u64;
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    file.sync_all().await?;
    Ok(total)
}

/// Pfad aus dem Archiv, nur aus normalen Teilen (kein `..`, keine Wurzel); `None` = ungültig.
fn safe_path(p: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::Normal(n) => out.push(n),
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(out)
}

/// tar.gz nach `dest` entpacken: nur Dateien und Ordner, keine Pfade nach draussen, kein
/// `.migration/`, keine WAL-/SHM-Dateien. Zurück: Anzahl Dateien und Bytes.
fn extract(archive: &Path, dest: &Path) -> AppResult<(u64, u64)> {
    let bad = |msg: String| AppError::BadRequest(format!("Umzug: ungültiges Archiv – {msg}"));
    std::fs::create_dir_all(dest)?;
    let file = std::fs::File::open(archive)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(io::BufReader::new(file)));
    tar.set_preserve_permissions(false);
    tar.set_preserve_mtime(true);
    tar.set_overwrite(true);
    let (mut files, mut bytes) = (0u64, 0u64);
    for entry in tar.entries().map_err(|e| bad(e.to_string()))? {
        let mut entry = entry.map_err(|e| bad(e.to_string()))?;
        let raw = entry.path().map_err(|e| bad(e.to_string()))?.into_owned();
        let Some(rel) = safe_path(&raw) else {
            return Err(bad(format!("unzulässiger Pfad {}", raw.display())));
        };
        let Some(first) = rel.components().next() else {
            continue;
        };
        let first = first.as_os_str().to_string_lossy();
        if first == DIR || first.ends_with("-wal") || first.ends_with("-shm") {
            continue;
        }
        match entry.header().entry_type() {
            tar::EntryType::Directory => {
                std::fs::create_dir_all(dest.join(&rel))?;
            }
            tar::EntryType::Regular | tar::EntryType::Continuous => {
                let size = entry.size();
                if !entry.unpack_in(dest).map_err(|e| bad(e.to_string()))? {
                    return Err(bad(format!("unzulässiger Pfad {}", raw.display())));
                }
                files += 1;
                bytes += size;
            }
            // PAX-/GNU-Zusatzköpfe liest tar selbst; Links, Geräte usw. nicht übernehmen
            other => {
                tracing::warn!("Umzug: Eintrag {} ({other:?}) übersprungen", rel.display());
            }
        }
    }
    Ok((files, bytes))
}

async fn check_manifest(path: &Path) -> AppResult<Manifest> {
    let text = tokio::fs::read(path).await.map_err(|_| {
        AppError::bad(format!(
            "Umzug: {MANIFEST} fehlt – kein nrzNetwork-Umzugsarchiv."
        ))
    })?;
    let m: Manifest = serde_json::from_slice(&text)
        .map_err(|e| AppError::bad(format!("Umzug: {MANIFEST} ungültig: {e}")))?;
    if m.format != FORMAT || m.app != APP {
        return Err(AppError::bad(format!(
            "Umzug: falsches Archiv ({} / {}, erwartet {FORMAT} / {APP}).",
            m.format, m.app
        )));
    }
    Ok(m)
}

/// Die Datenbank im Archiv muss sich öffnen lassen und darf nicht neuer sein als dieses Programm.
async fn check_database(path: &Path) -> AppResult<()> {
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Connection};
    if !tokio::fs::try_exists(path).await.unwrap_or(false) {
        return Err(AppError::bad("Umzug: Datenbank fehlt im Archiv."));
    }
    let mut conn = SqliteConnectOptions::new()
        .filename(path)
        .read_only(true)
        .connect()
        .await
        .map_err(|e| AppError::bad(format!("Umzug: Datenbank nicht lesbar: {e}")))?;
    let level: Option<i64> = sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations")
        .fetch_one(&mut conn)
        .await
        .map_err(|e| AppError::bad(format!("Umzug: Datenbank nicht lesbar: {e}")))?;
    let _ = conn.close().await;
    let ours = crate::db::latest_migration();
    if level.unwrap_or(0) > ours {
        return Err(AppError::bad(format!(
            "Umzug: Die Daten stammen von einer neueren nrzNetwork-Fassung (Schema {}, hier {ours}) – \
             erst diese Instanz aktualisieren.",
            level.unwrap_or(0)
        )));
    }
    Ok(())
}

/// Nach einem Import: kurz warten (die Antwort geht noch raus), Datenbank schliessen und mit
/// Code 75 beenden – der Supervisor startet neu und [`apply_pending`] übernimmt die Daten.
pub fn schedule_restart(pool: sqlx::SqlitePool) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(1)).await;
        tracing::warn!("Umzug: Neustart zur Übernahme der Daten (Exit-Code {RESTART_EXIT_CODE})");
        let _ = tokio::time::timeout(Duration::from_secs(5), pool.close()).await;
        std::process::exit(RESTART_EXIT_CODE);
    });
}

/// Beim Start vor dem Öffnen der Datenbank: Zwischendateien entfernen und einen fertigen
/// Import übernehmen. Der bisherige Inhalt landet in `.migration/backup-<Unix-Zeit>/`.
/// Zurück: true, wenn Daten übernommen wurden.
pub fn apply_pending(data_dir: &Path) -> AppResult<bool> {
    let mig = migration_dir(data_dir);
    let _ = std::fs::remove_dir_all(tmp_dir(data_dir));
    let incoming = mig.join("incoming");
    let ready = mig.join(READY);
    if !incoming.is_dir() || !ready.is_file() {
        return Ok(false);
    }
    let stamp = crate::db::now();
    let mut backup = mig.join(format!("backup-{stamp}"));
    let mut n = 1;
    while backup.exists() {
        backup = mig.join(format!("backup-{stamp}-{n}"));
        n += 1;
    }
    tracing::warn!(
        "Umzug: übernehme importierte Daten, bisheriger Inhalt nach {}",
        backup.display()
    );
    std::fs::create_dir_all(&backup)?;
    let names = |dir: &Path| -> io::Result<Vec<std::ffi::OsString>> {
        Ok(std::fs::read_dir(dir)?
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| n != DIR)
            .collect())
    };

    // 1. Bisheriges sichern
    let mut moved_out = Vec::new();
    for name in names(data_dir)? {
        if let Err(e) = std::fs::rename(data_dir.join(&name), backup.join(&name)) {
            // Inzwischen verschwunden (z. B. -wal/-shm einer gerade geschlossenen Datenbank)
            if e.kind() == io::ErrorKind::NotFound {
                continue;
            }
            for n in &moved_out {
                let _ = std::fs::rename(backup.join(n), data_dir.join(n));
            }
            return Err(AppError::Config(format!(
                "Umzug: {} liess sich nicht sichern: {e}",
                name.to_string_lossy()
            )));
        }
        moved_out.push(name);
    }
    // 2. Neues übernehmen
    let mut moved_in = Vec::new();
    for name in names(&incoming)? {
        let target = if name == MANIFEST {
            mig.join(format!("imported-{stamp}.json"))
        } else {
            data_dir.join(&name)
        };
        if let Err(e) = std::fs::rename(incoming.join(&name), &target) {
            // Zurückrollen: Neues wieder weg, Altes zurück
            for (n, t) in &moved_in {
                let _ = std::fs::rename(t, incoming.join(n));
            }
            for n in &moved_out {
                let _ = std::fs::rename(backup.join(n), data_dir.join(n));
            }
            return Err(AppError::Config(format!(
                "Umzug: {} liess sich nicht übernehmen: {e}",
                name.to_string_lossy()
            )));
        }
        moved_in.push((name, target));
    }
    let _ = std::fs::remove_file(&ready);
    let _ = std::fs::remove_dir_all(&incoming);
    tracing::warn!(
        "Umzug: {} Einträge übernommen, Sicherung des alten Stands in {}",
        moved_in.len(),
        backup.display()
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_names() {
        assert_eq!(
            safe_path(Path::new("./tls/cert.pem")),
            Some(PathBuf::from("tls/cert.pem"))
        );
        assert_eq!(safe_path(Path::new("../x")), None);
        assert_eq!(safe_path(Path::new("/etc/passwd")), None);
        assert_eq!(safe_path(Path::new("a/../../x")), None);
        assert!(skip_top("nrzdns.db-wal", "nrzdns.db"));
        assert!(skip_top(".migration", "nrzdns.db"));
        assert!(!skip_top("blocklists", "nrzdns.db"));
        assert!(transient("x.lock") && transient(".tmpabc") && !transient("cert.pem"));
    }

    #[test]
    fn tokens_expire_only_after_window() {
        let s = MigrationState::default();
        let t = s.offer();
        assert!(t.len() >= 32);
        assert!(s.valid(&t) && s.valid(&t));
        assert!(!s.valid("falsch"));
        s.downloads
            .lock()
            .unwrap()
            .insert(t.clone(), Instant::now() - Duration::from_secs(1));
        assert!(!s.valid(&t));
    }

    #[test]
    fn rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        let archive = dir.path().join("evil.tar.gz");
        {
            let gz = flate2::write::GzEncoder::new(
                std::fs::File::create(&archive).unwrap(),
                flate2::Compression::fast(),
            );
            let mut b = tar::Builder::new(gz);
            let data = b"boese";
            let mut h = tar::Header::new_gnu();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_entry_type(tar::EntryType::Regular);
            // set_path verweigert `..`, darum den Namen roh setzen
            h.as_old_mut().name[..9].copy_from_slice(b"../x.txt\0");
            h.set_cksum();
            b.append(&h, &data[..]).unwrap();
            b.into_inner().unwrap().finish().unwrap();
        }
        let dest = dir.path().join("out");
        assert!(extract(&archive, &dest).is_err());
        assert!(!dir.path().join("x.txt").exists());
    }
}
