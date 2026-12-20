//! Redaction of secret-bearing config fields before the config is exposed
//! through any UI/API. Every place that serializes `AegisConfig` for a
//! client must go through [`redacted_config_json`].

use crate::config::schema::AegisConfig;

/// Placeholder sent instead of a secret. Update paths treat it as "unchanged".
pub const MASK: &str = "***";

/// Secret fields as JSON paths (`*` matches every key at that level).
pub const SECRET_PATHS: &[&[&str]] = &[
    &["abuseipdb", "api_key"],
    &["alerting", "email", "smtp_password"],
    &["alerting", "telegram", "bot_token"],
    &["alerting", "slack", "webhook_url"],
    &["alerting", "webhook", "url"],
    &["enrichment", "abuseipdb_key"],
    &["enrichment", "shodan_key"],
    &["enrichment", "greynoise_key"],
    &["response", "geoip", "maxmind_license_key"],
    &["threat_intel", "feeds", "*", "api_key"],
];

/// Fields removed entirely (not just masked).
const REMOVED_PATHS: &[&[&str]] = &[&["dashboard", "token_file"]];

/// True if a submitted value is the mask (or only mask/bullet characters),
/// meaning "leave the stored secret unchanged".
pub fn is_mask(value: &str) -> bool {
    let v = value.trim();
    !v.is_empty() && v.chars().all(|c| c == '*' || c == '\u{2022}')
}

fn mask_path(value: &mut serde_json::Value, path: &[&str]) {
    let Some((first, rest)) = path.split_first() else {
        return;
    };
    let Some(obj) = value.as_object_mut() else {
        return;
    };
    if rest.is_empty() {
        if let Some(v) = obj.get_mut(*first) {
            let non_empty = match v {
                serde_json::Value::Null => false,
                serde_json::Value::String(s) => !s.is_empty(),
                _ => true,
            };
            if non_empty {
                *v = serde_json::json!(MASK);
            }
        }
        return;
    }
    if *first == "*" {
        for child in obj.values_mut() {
            mask_path(child, rest);
        }
    } else if let Some(child) = obj.get_mut(*first) {
        mask_path(child, rest);
    }
}

fn remove_path(value: &mut serde_json::Value, path: &[&str]) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let mut cur = value;
    for p in parents {
        match cur.get_mut(*p) {
            Some(next) => cur = next,
            None => return,
        }
    }
    if let Some(obj) = cur.as_object_mut() {
        obj.remove(*last);
    }
}

/// Mask every secret field in an already-serialized config value.
pub fn redact_config_value(value: &mut serde_json::Value) {
    for path in SECRET_PATHS {
        mask_path(value, path);
    }
    for path in REMOVED_PATHS {
        remove_path(value, path);
    }
}

/// Serialize a config for a client with all secrets masked.
pub fn redacted_config_json(config: &AegisConfig) -> serde_json::Value {
    let mut v = serde_json::to_value(config).unwrap_or_else(|_| serde_json::json!({}));
    redact_config_value(&mut v);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::FeedConfig;

    #[test]
    fn all_secrets_masked() {
        let mut c = AegisConfig::default();
        c.abuseipdb.api_key = "ABUSEKEYabusekey0123456789secret".into();
        c.alerting.email.smtp_password = "SMTPSECRETpw".into();
        c.alerting.telegram.bot_token = "TGSECRET:token".into();
        c.alerting.slack.webhook_url = "https://hooks.slack.com/SLACKSECRET".into();
        c.alerting.webhook.url = "https://example.invalid/WEBHOOKSECRET".into();
        c.response.geoip.maxmind_license_key = "GEOIPSECRET".into();
        c.threat_intel.feeds.insert(
            "custom".into(),
            FeedConfig {
                url: "https://feed.invalid".into(),
                enabled: true,
                weight: 50,
                api_key: Some("FEEDSECRET".into()),
                min_confidence: None,
            },
        );
        let v = redacted_config_json(&c);
        let s = v.to_string();
        for secret in [
            "ABUSEKEY",
            "SMTPSECRET",
            "TGSECRET",
            "SLACKSECRET",
            "WEBHOOKSECRET",
            "GEOIPSECRET",
            "FEEDSECRET",
        ] {
            assert!(!s.contains(secret), "{secret} leaked");
        }
        assert_eq!(v["abuseipdb"]["api_key"], MASK);
        assert_eq!(v["threat_intel"]["feeds"]["custom"]["api_key"], MASK);
        assert!(v["dashboard"].get("token_file").is_none());
        // Non-secret fields survive.
        assert_eq!(v["abuseipdb"]["min_severity"], "high");
    }

    #[test]
    fn empty_secrets_stay_empty() {
        let v = redacted_config_json(&AegisConfig::default());
        assert_eq!(v["abuseipdb"]["api_key"], "");
        assert_eq!(v["alerting"]["telegram"]["bot_token"], "");
    }

    #[test]
    fn mask_detection() {
        assert!(is_mask("***"));
        assert!(is_mask(" \u{2022}\u{2022}\u{2022}\u{2022} "));
        assert!(!is_mask(""));
        assert!(!is_mask("abc***"));
    }

    /// Walk the serialized default config and require every secret-looking
    /// leaf (`*key`, `*token`, `*password`, `*secret`, `webhook_url`, and the
    /// generic webhook `url`) to be covered by SECRET_PATHS, so a newly added
    /// secret field can never be exposed through the UI by omission.
    #[test]
    fn registry_covers_every_secret_looking_field() {
        fn looks_secret(name: &str) -> bool {
            let n = name.to_ascii_lowercase();
            (n.ends_with("key") && n != "key_hint" && !n.ends_with("per_key"))
                || n.ends_with("token")
                || n.ends_with("password")
                || n.ends_with("secret")
                || n == "webhook_url"
        }
        fn covered(path: &[String]) -> bool {
            SECRET_PATHS.iter().any(|p| {
                p.len() == path.len()
                    && p.iter()
                        .zip(path)
                        .all(|(a, b)| *a == "*" || *a == b.as_str())
            }) || REMOVED_PATHS
                .iter()
                .any(|p| p.len() == path.len() && p.iter().zip(path).all(|(a, b)| *a == b.as_str()))
        }
        fn walk(v: &serde_json::Value, path: &mut Vec<String>, missing: &mut Vec<String>) {
            if let Some(obj) = v.as_object() {
                for (k, child) in obj {
                    path.push(k.clone());
                    if child.is_object() {
                        walk(child, path, missing);
                    } else if looks_secret(k) && !covered(path) {
                        missing.push(path.join("."));
                    }
                    path.pop();
                }
            }
        }
        let mut c = AegisConfig::default();
        // Ensure the per-feed api_key shape is present in the walk.
        c.threat_intel.feeds.insert(
            "probe".into(),
            FeedConfig {
                url: "https://feed.invalid".into(),
                enabled: true,
                weight: 1,
                api_key: Some(String::new()),
                min_confidence: None,
            },
        );
        let v = serde_json::to_value(&c).unwrap();
        let mut missing = Vec::new();
        walk(&v, &mut Vec::new(), &mut missing);
        assert!(
            missing.is_empty(),
            "secret-looking fields not in SECRET_PATHS: {missing:?}"
        );
    }
}
