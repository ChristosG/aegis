//! When the daemon turns an audit into an event: quiet while nothing
//! changes, loud when a new issue appears, a reminder every
//! `remind_after_hours` while issues stay unresolved, and one Info event
//! when everything is fixed.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};

use super::AuditReport;
use crate::core::threat::{ThreatEvent, ThreatSeverity, ThreatType};

/// At most this many issues are itemized in an event's details.
const MAX_DETAIL_ISSUES: usize = 50;

/// Emission state carried across audits by the watch loop.
#[derive(Debug, Clone)]
pub struct EmitPolicy {
    remind_after: Option<chrono::Duration>,
    /// Keys of the issues present at the last audit.
    known: BTreeSet<String>,
    /// When the last issue event (new or reminder) was sent.
    last_emit: Option<DateTime<Utc>>,
}

impl EmitPolicy {
    /// `remind_after_hours = 0` disables reminders.
    pub fn new(remind_after_hours: u64) -> Self {
        Self {
            remind_after: (remind_after_hours > 0)
                .then(|| chrono::Duration::hours(remind_after_hours.min(1 << 20) as i64)),
            known: BTreeSet::new(),
            last_emit: None,
        }
    }

    /// Feed one audit result; returns the event to send, if any.
    pub fn observe(&mut self, report: &AuditReport, now: DateTime<Utc>) -> Option<ThreatEvent> {
        let keys: BTreeSet<String> = report.issues.iter().map(|i| i.key()).collect();
        if keys.is_empty() {
            if self.known.is_empty() {
                return None;
            }
            self.known.clear();
            self.last_emit = None;
            return Some(resolved_event(report, now));
        }
        let new_count = keys.difference(&self.known).count();
        self.known = keys;
        let remind_due = match (self.remind_after, self.last_emit) {
            (Some(every), Some(last)) => now - last >= every,
            _ => false,
        };
        if new_count > 0 {
            self.last_emit = Some(now);
            summary_event(report, new_count, "new", now)
        } else if remind_due {
            self.last_emit = Some(now);
            summary_event(report, 0, "reminder", now)
        } else {
            // Unchanged, or only some issues fixed: stay quiet.
            None
        }
    }
}

/// Engine dedup keys on `type|ip|target`; this policy already decides when
/// to speak, so every emitted event gets a distinct target.
fn target(report: &AuditReport, now: DateTime<Utc>) -> String {
    format!("{}#{}", report.config_path.display(), now.timestamp())
}

/// One event summarizing every issue in `report` (`None` when clean).
/// `notice` is `new`, `reminder` or `scan`.
pub(super) fn summary_event(
    report: &AuditReport,
    new_count: usize,
    notice: &str,
    now: DateTime<Utc>,
) -> Option<ThreatEvent> {
    let first = report.issues.first()?;
    let n = report.issues.len();
    let severity = report
        .issues
        .iter()
        .map(|i| i.severity)
        .max()
        .unwrap_or(ThreatSeverity::Medium)
        // Config findings alert; they never qualify for a block.
        .min(ThreatSeverity::Medium);
    let lead = match notice {
        "new" => format!("{new_count} new, {n} total"),
        "reminder" => format!("{n} still unresolved"),
        _ => format!("{n} total"),
    };
    let more = if n > 1 {
        format!(" (+{} more: see details or run `aegis check`)", n - 1)
    } else {
        String::new()
    };
    let description = format!(
        "nginx config: sites Aegis cannot fully protect ({lead}). {}{more}",
        first.message
    );
    let mut event = ThreatEvent::new(ThreatType::NginxConfigIssue, "nginx_audit", description)
        .with_severity(severity)
        .with_target(target(report, now))
        .with_detail("notice", notice)
        .with_detail("issue_count", n.to_string())
        .with_detail("new_issues", new_count.to_string())
        .with_detail("servers_checked", report.servers_checked.to_string())
        .with_detail("config_path", report.config_path.display().to_string());
    for (i, issue) in report.issues.iter().take(MAX_DETAIL_ISSUES).enumerate() {
        event = event.with_detail(format!("issue_{:02}", i + 1), issue.summary_line());
    }
    Some(event)
}

fn resolved_event(report: &AuditReport, now: DateTime<Utc>) -> ThreatEvent {
    ThreatEvent::new(
        ThreatType::NginxConfigIssue,
        "nginx_audit",
        format!(
            "nginx config: all previously reported issues are resolved ({} site(s) checked).",
            report.servers_checked
        ),
    )
    .with_severity(ThreatSeverity::Info)
    .with_target(target(report, now))
    .with_detail("notice", "resolved")
    .with_detail("issue_count", "0")
    .with_detail("servers_checked", report.servers_checked.to_string())
    .with_detail("config_path", report.config_path.display().to_string())
}
