//! WP-F: with a 2 s daemon interval the web module must read only the bytes
//! appended since its previous scan, never the whole access log again.

use std::io::Write;

use aegis::config::schema::WebConfig;
use aegis::core::threat::ThreatType;
use aegis::modules::web::WebModule;
use aegis::modules::ScanModule;
use aegis::util::log_cursor::LogCursors;

fn line(ip: &str, request: &str) -> String {
    format!(r#"{ip} - - [20/Dec/2026:10:00:00 +0000] "{request}" 200 512 "-" "Mozilla/5.0""#)
}

fn config(log: &std::path::Path) -> WebConfig {
    WebConfig {
        access_log_paths: vec![log.to_string_lossy().into_owned()],
        ..WebConfig::default()
    }
}

#[tokio::test]
async fn web_scan_reads_only_new_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    let cursor_file = LogCursors::path_for_module("web", dir.path());

    // A big benign history plus one attack at the end.
    let mut history: String = (0..20_000)
        .map(|i| line("198.51.100.7", &format!("GET /page/{i} HTTP/1.1")) + "\n")
        .collect();
    history.push_str(&line(
        "203.0.113.5",
        "GET /search?q=1'+UNION+SELECT+*+FROM+users HTTP/1.1",
    ));
    history.push('\n');
    std::fs::write(&log, &history).unwrap();

    let module = WebModule::new(config(&log), dir.path().to_path_buf());
    let first = module.scan().await.unwrap();
    assert!(first
        .iter()
        .any(|t| t.threat_type == ThreatType::SqlInjection
            && t.source_ip.map(|ip| ip.to_string()).as_deref() == Some("203.0.113.5")));
    let saved = LogCursors::load(&cursor_file);
    assert_eq!(saved.offset(&log), Some(history.len() as u64));

    // Nothing appended: nothing re-read, nothing re-detected.
    let idle = module.scan().await.unwrap();
    assert!(idle.is_empty(), "re-read old bytes: {idle:?}");

    // Overwrite the already-read history in place (same inode, same
    // length) with attacks. A reader that re-read old bytes would flag them.
    let poisoned = history.replace("GET /page/", "GET /../..");
    assert_eq!(poisoned.len(), history.len());
    let mut f = std::fs::OpenOptions::new().write(true).open(&log).unwrap();
    f.write_all(poisoned.as_bytes()).unwrap();
    drop(f);

    // Append one new attack from a new IP: only it is detected.
    let appended = line(
        "192.0.2.44",
        "GET /search?id=1+UNION+ALL+SELECT+password HTTP/1.1",
    ) + "\n";
    let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
    f.write_all(appended.as_bytes()).unwrap();
    drop(f);

    let second = module.scan().await.unwrap();
    assert!(!second.is_empty());
    for t in &second {
        assert_eq!(
            t.source_ip.map(|ip| ip.to_string()).as_deref(),
            Some("192.0.2.44"),
            "old bytes were re-read: {t:?}"
        );
    }
    let saved = LogCursors::load(&cursor_file);
    assert_eq!(
        saved.offset(&log),
        Some((history.len() + appended.len()) as u64)
    );

    // Control: the poisoned bytes ARE detectable, so the assertions above
    // prove they were not re-read (fresh cursor dir = full tail read).
    let fresh_dir = tempfile::tempdir().unwrap();
    let fresh = WebModule::new(config(&log), fresh_dir.path().to_path_buf());
    let all = fresh.scan().await.unwrap();
    assert!(all
        .iter()
        .any(|t| t.source_ip.map(|ip| ip.to_string()).as_deref() == Some("198.51.100.7")));
}
