//! The core Aegis engine that orchestrates security scanning modules,
//! processes threat events, coordinates automated responses, and manages
//! both one-shot scan and continuous daemon modes.

use std::sync::Arc;
use std::time::Instant;

use anyhow::Result;
use chrono::Utc;
use colored::Colorize;
use tokio::sync::RwLock;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::alerting::AlertManager;
use crate::cli::output::{self, ScanSummary};
use crate::config::defaults::resolve_path;
use crate::config::schema::AegisConfig;
use crate::core::event_bus::EventBus;
use crate::core::scheduler::Scheduler;
use crate::core::state::AppState;
use crate::core::threat::ThreatEvent;
use crate::modules::{self, ScanModule};
use crate::response::{ResponseAction, ResponseEngine};
use crate::storage::{SeenEntry, Storage};
use crate::util::trusted_ips::TrustedIpsReader;

/// The central Aegis engine that orchestrates scanning modules, processes
/// threat events, and coordinates automated responses.
pub struct Engine {
    /// Shared application state (threats, blocked IPs, posture, config).
    state: Arc<RwLock<AppState>>,
    /// Registered scanning modules (Arc for sharing with daemon tasks).
    modules: Vec<Arc<dyn ScanModule>>,
    /// Publish-subscribe bus for distributing threat events.
    event_bus: EventBus,
    /// Configuration snapshot.
    config: AegisConfig,
    /// Automated response engine (Arc for sharing with web dashboard).
    response_engine: Arc<ResponseEngine>,
    /// Alerting subsystem (email, webhook, log file) (Arc for sharing).
    alert_manager: Arc<AlertManager>,
    /// Persistence layer for threat logs and dedup state (Arc for sharing).
    storage: Arc<Storage>,
    /// v4 WP-B: IPs with a recent successful SSH login (never auto-blocked).
    trusted_ips: TrustedIpsReader,
    /// WP-E: opt-in AbuseIPDB reporter (no-op unless `[abuseipdb] enabled`).
    abuseipdb: crate::alerting::abuseipdb::AbuseIpdbReporter,
}

impl Engine {
    /// Create a new Engine, registering all modules enabled in the configuration.
    ///
    /// The engine initialises shared state from the configuration, creates an
    /// event bus with a 1024-event capacity, builds the response engine, and
    /// instantiates every scan module listed in `config.general.modules`.
    ///
    /// If a persisted block list exists on disk, it is loaded into state so
    /// that previously blocked IPs are remembered across runs.
    pub fn new(config: AegisConfig) -> Self {
        let event_bus = EventBus::new(1024);
        let data_dir = resolve_path(&config.general.data_dir);
        // v2.6.1: merge [network] excluded_destinations into the response
        // engine's safety-pin list so the response layer ALSO refuses to
        // install firewall rules against loopback/link-local — defense in
        // depth against any future detector path that forgets to filter.
        crate::response::notify::set_recipients(config.response.desktop_notify_users.clone());
        let response_engine = ResponseEngine::new_with_extra_safety_pin(
            config.response.clone(),
            data_dir.clone(),
            &config.network.excluded_destinations,
        );
        let alert_manager = AlertManager::new(config.alerting.clone());
        let abuseipdb = crate::alerting::abuseipdb::AbuseIpdbReporter::new(&data_dir);
        let mut enabled_modules = modules::create_modules(&config);
        // v4 WP-A: the nftset backend's companion (feed sets + kernel
        // port-scan detection) runs whenever nftset is active.
        if response_engine.firewall_backend_name() == "nftset" {
            enabled_modules.push(Arc::new(
                modules::kernel_guard::KernelGuardModule::from_config(
                    &config,
                    crate::response::runner::system_runner(),
                ),
            ));
        }

        info!(
            module_count = enabled_modules.len(),
            "Engine initialised with {} module(s)",
            enabled_modules.len()
        );

        // Build initial state and try to load persisted block list.
        let mut initial_state = AppState::with_config(config.clone());
        let storage = Storage::new(&data_dir);
        let block_list = storage.load_block_list();
        // Non-empty persisted list = we are looking at the daemon's real
        // data_dir (guards the legacy migration below).
        let block_list_present = matches!(&block_list, Ok(m) if !m.is_empty());
        if let Ok(blocked) = block_list {
            if !blocked.is_empty() {
                // Filter out expired blocks before restoring.
                let now = chrono::Utc::now();
                let mut active: std::collections::HashMap<_, _> = blocked
                    .into_iter()
                    .filter(|(_, entry)| entry.expires_at.is_none_or(|exp| exp > now))
                    .collect();

                // Self-heal: refuse to restore any IP that the current
                // whitelist covers (including via IPv4-mapped-IPv6
                // canonicalization). Persisted state from pre-fix versions
                // may contain loopback, RFC1918, or ::ffff:* entries from
                // the 2026-04-10 detector bug class — restoring them
                // verbatim would reintroduce the outage. Instead, drop them
                // from the in-memory state so the next save rewrites
                // block_list.json without the poison entries.
                let before = active.len();
                active.retain(|ip, _entry| {
                    if response_engine.is_whitelisted(ip) {
                        warn!(
                            ip = %ip,
                            "Refusing to restore whitelisted IP from persisted block list \
                             (possible stale entry from pre-fix version \u{2014} will be purged)"
                        );
                        false
                    } else {
                        true
                    }
                });
                let purged = before - active.len();
                if purged > 0 {
                    warn!(
                        purged,
                        "Purged {} whitelisted/loopback entries from restored block list", purged
                    );
                }

                if !active.is_empty() {
                    info!(
                        count = active.len(),
                        "Restoring {} blocked IP(s) from disk",
                        active.len()
                    );
                    // Re-apply firewall rules for persisted blocks, with
                    // their remaining duration (nftset: one transaction).
                    let restored = response_engine.restore_firewall_blocks(&active);
                    info!(restored, "Restored firewall rules for blocked IPs");
                    initial_state.blocked_ips = active;
                }
            }
        }

        // v4 WP-C: reputation scores survive restarts (data_dir/reputation.json).
        initial_state.reputation =
            crate::core::reputation::ReputationEngine::load(config.reputation.clone(), &data_dir);

        // v4 WP-A: move a legacy iptables AEGIS_BLOCK chain into the nftset
        // sets (still-active IPs only), then delete it. No-op for other
        // backends and once migrated. Skipped if the block list is missing,
        // empty or unreadable: without it every legacy rule would look like
        // an orphan and be dropped.
        if block_list_present {
            let _ = response_engine.migrate_legacy_firewall(&initial_state.blocked_ips);
        }

        // Restore strike history for repeat offender tracking.
        match storage.load_strike_history() {
            Ok(history) if !history.is_empty() => {
                info!(
                    count = history.len(),
                    "Restoring {} strike record(s) from disk",
                    history.len()
                );
                initial_state.strike_history = history;
            }
            Err(e) => {
                warn!(error = %e, "Failed to load strike history");
            }
            _ => {}
        }

        // Restore historical threats so the dashboard shows them on restart.
        match storage.load_threats() {
            Ok(threats) if !threats.is_empty() => {
                info!(
                    count = threats.len(),
                    "Restoring {} threat(s) from disk",
                    threats.len()
                );
                initial_state.add_threats(threats);
                // Cap immediately to prevent OOM from large threat logs.
                let evicted = initial_state.cap_threats();
                if evicted > 0 {
                    info!(evicted, "Capped in-memory threats on startup");
                }
            }
            _ => {}
        }

        Self {
            state: Arc::new(RwLock::new(initial_state)),
            modules: enabled_modules,
            event_bus,
            config,
            response_engine: Arc::new(response_engine),
            alert_manager: Arc::new(alert_manager),
            storage: Arc::new(storage),
            trusted_ips: TrustedIpsReader::new(&data_dir),
            abuseipdb,
        }
    }

    /// Register an additional scanning module at runtime.
    pub fn register_module(&mut self, module: Box<dyn ScanModule>) {
        info!(module = module.name(), "Registering additional module");
        self.modules.push(Arc::from(module));
    }

    /// Return a clone of the shared application state handle.
    pub fn state(&self) -> Arc<RwLock<AppState>> {
        Arc::clone(&self.state)
    }

    /// Return a reference to the event bus.
    pub fn event_bus(&self) -> &EventBus {
        &self.event_bus
    }

    /// Return a clone of the event bus (for web dashboard sharing).
    pub fn event_bus_clone(&self) -> EventBus {
        self.event_bus.clone()
    }

    /// Return the Arc-wrapped config for sharing.
    pub fn config(&self) -> &AegisConfig {
        &self.config
    }

    /// Return the Arc-wrapped response engine for sharing.
    pub fn response_engine(&self) -> Arc<ResponseEngine> {
        Arc::clone(&self.response_engine)
    }

    /// Return the Arc-wrapped alert manager for sharing.
    pub fn alert_manager(&self) -> Arc<AlertManager> {
        Arc::clone(&self.alert_manager)
    }

    /// Return the Arc-wrapped storage for sharing.
    pub fn storage(&self) -> Arc<Storage> {
        Arc::clone(&self.storage)
    }

    // -----------------------------------------------------------------------
    // Manual CLI block/unblock
    // -----------------------------------------------------------------------

    /// Block an IP manually (CLI). Adds firewall rule, updates state, persists.
    pub async fn cli_block_ip(&self, entry: crate::core::state::BlockEntry) -> Result<()> {
        let duration = crate::response::remaining_duration(&entry);
        if let Err(e) = self
            .response_engine
            .block_ip_firewall_for(&entry.ip, duration)
        {
            warn!(ip = %entry.ip, error = %e, "Firewall block failed (may need root)");
        }
        let mut state = self.state.write().await;
        state.block_ip(entry);
        if let Err(e) = self.storage.save_block_list(&state.blocked_ips) {
            warn!(error = %e, "Failed to persist block list");
        }
        Ok(())
    }

    /// Unblock an IP manually (CLI). Removes firewall rule, updates state, persists.
    pub async fn cli_unblock_ip(&self, ip: &std::net::IpAddr) -> Result<bool> {
        if let Err(e) = self.response_engine.unblock_ip_firewall(ip) {
            warn!(ip = %ip, error = %e, "Firewall unblock failed");
        }
        let mut state = self.state.write().await;
        let removed = state.unblock_ip(ip);
        if removed {
            if let Err(e) = self.storage.save_block_list(&state.blocked_ips) {
                warn!(error = %e, "Failed to persist block list");
            }
        }
        Ok(removed)
    }

    /// v4.2: apply a CLI request inside the daemon, so the kernel set, the
    /// nginx blocklist and the Cloudflare edge list (which follow this
    /// state) all change.
    pub async fn apply_control(
        &self,
        req: crate::core::control::ControlRequest,
    ) -> crate::core::control::ControlAck {
        use crate::core::control::{ControlAck, ControlOp};
        let (ok, changed, message) = match req.op {
            ControlOp::Block {
                ip,
                expires_at,
                reason,
            } => {
                let r = self
                    .cli_block_ip(crate::core::state::BlockEntry {
                        ip,
                        reason,
                        blocked_at: Utc::now(),
                        expires_at,
                        auto: false,
                    })
                    .await;
                info!(ip = %ip, "IP blocked via CLI (daemon)");
                match r {
                    Ok(()) => (true, true, format!("blocked {ip}")),
                    Err(e) => (false, false, format!("block failed: {e}")),
                }
            }
            ControlOp::Unblock { ip } => match self.cli_unblock_ip(&ip).await {
                Ok(removed) => {
                    // Clean slate: one more hit must not re-block it at once.
                    self.state.write().await.reputation.forget(&ip);
                    info!(ip = %ip, removed, "IP unblocked via CLI (daemon)");
                    let msg = if removed {
                        format!("unblocked {ip}")
                    } else {
                        format!("{ip} was not in the block list")
                    };
                    (true, removed, msg)
                }
                Err(e) => (false, false, format!("unblock failed: {e}")),
            },
            ControlOp::NotifyTest => {
                let d = tokio::task::spawn_blocking(|| {
                    crate::response::notify::deliver(
                        "Aegis: test notification",
                        "Desktop alerts from the Aegis daemon reach this session.",
                        "normal",
                        "aegis.test",
                    )
                })
                .await
                .unwrap_or_default();
                if d.delivered > 0 {
                    let mut msg = format!(
                        "test notification sent to {} desktop session(s)",
                        d.delivered
                    );
                    if !d.problems.is_empty() {
                        msg.push_str(&format!("; not to: {}", d.explain()));
                    }
                    (true, true, msg)
                } else if !self.config.response.desktop_notifications {
                    (
                        false,
                        false,
                        "desktop_notifications is off in [response]".into(),
                    )
                } else {
                    (false, false, format!("not delivered: {}", d.explain()))
                }
            }
        };
        ControlAck {
            id: req.id,
            ok,
            changed,
            message,
        }
    }

    // -----------------------------------------------------------------------
    // One-shot scan
    // -----------------------------------------------------------------------

    /// Run a one-shot scan across selected modules (or all if `module_filter`
    /// is `None`). Returns the collected threat events.
    ///
    /// If `auto_respond` is true the response engine is invoked for each
    /// detected threat after all modules have completed. IPs that are already
    /// blocked are skipped (no duplicate firewall rules).
    pub async fn run_scan(
        &self,
        module_filter: Option<Vec<String>>,
        auto_respond: bool,
    ) -> Result<Vec<ThreatEvent>> {
        let scan_start = Instant::now();
        let mut all_threats: Vec<ThreatEvent> = Vec::new();
        let mut modules_run: Vec<String> = Vec::new();

        // Record that a scan has started.
        {
            let mut state = self.state.write().await;
            state.record_scan();
        }

        output::print_banner();

        for module in &self.modules {
            // Apply module filter if specified.
            if let Some(ref filter) = module_filter {
                if !filter.iter().any(|f| f == module.name()) {
                    continue;
                }
            }

            output::print_scan_header(module.name());
            info!(module = module.name(), "Running scan module");

            match module.scan().await {
                Ok(threats) => {
                    info!(
                        module = module.name(),
                        count = threats.len(),
                        "Module scan complete"
                    );

                    // Print each threat and publish it on the event bus.
                    for threat in &threats {
                        output::print_threat(threat);
                        self.event_bus.try_publish(threat.clone());
                    }

                    all_threats.extend(threats);
                    modules_run.push(module.name().to_string());

                    // Mark module as run in shared state.
                    {
                        let mut state = self.state.write().await;
                        state.mark_module_run(module.name());
                    }
                }
                Err(e) => {
                    error!(
                        module = module.name(),
                        error = %e,
                        "Module scan failed"
                    );
                    eprintln!(
                        "  {} Module '{}' failed: {}",
                        "ERROR".red(),
                        module.name(),
                        e
                    );
                }
            }
        }

        // ---------------------------------------------------------------
        // Deduplication: filter out threats already seen within the TTL
        // ---------------------------------------------------------------
        let dedup_ttl = Scheduler::parse_duration(&self.config.general.dedup_ttl)
            .unwrap_or(std::time::Duration::from_secs(3600));
        let dedup_enabled = dedup_ttl.as_secs() > 0;

        let mut seen = self.storage.load_seen_threats().unwrap_or_default();
        // Prune entries older than 24h to keep file size bounded.
        Storage::prune_seen_threats(&mut seen, std::time::Duration::from_secs(86400));

        let mut suppressed_count: usize = 0;

        if dedup_enabled {
            let now = Utc::now();
            let ttl_chrono =
                chrono::Duration::from_std(dedup_ttl).unwrap_or(chrono::Duration::hours(1));
            let cutoff = now - ttl_chrono;

            let total_before = all_threats.len();
            all_threats.retain(|threat| {
                let fp = threat_fingerprint(threat);
                if let Some(entry) = seen.get(&fp) {
                    if entry.last_seen >= cutoff {
                        return false; // suppress
                    }
                }
                true
            });
            suppressed_count = total_before - all_threats.len();

            if suppressed_count > 0 {
                info!(
                    suppressed = suppressed_count,
                    "Suppressed previously seen threats within TTL"
                );
            }
        }

        // Auto-respond if enabled.
        if auto_respond && self.config.response.enabled {
            info!("Running auto-response for {} threat(s)", all_threats.len());
            self.auto_respond(&mut all_threats).await;

            // Persist the updated block list and strike history to disk.
            self.persist_block_list().await;
            {
                let state = self.state.read().await;
                if let Err(e) = self.storage.save_strike_history(&state.strike_history) {
                    warn!(error = %e, "Failed to persist strike history after scan");
                }
            }
        }

        // Update seen-threats with the new (non-suppressed) threats.
        let now = Utc::now();
        for threat in &all_threats {
            let fp = threat_fingerprint(threat);
            let entry = seen.entry(fp).or_insert_with(|| SeenEntry {
                first_seen: now,
                last_seen: now,
                count: 0,
                responded: false,
            });
            entry.last_seen = now;
            entry.count += 1;
            if threat.auto_responded {
                entry.responded = true;
            }
        }
        if let Err(e) = self.storage.save_seen_threats(&seen) {
            warn!(error = %e, "Failed to persist seen threats");
        }

        // Write threats to the JSONL log.
        if let Err(e) = self.storage.append_threats(&all_threats) {
            warn!(error = %e, "Failed to write threats to JSONL log");
        }

        // Send alerts (email, webhook, etc.) for each threat.
        for threat in &all_threats {
            if let Err(e) = self.alert_manager.alert(threat).await {
                warn!(error = %e, "Alert delivery failed");
            }
        }

        // Print summary (before moving threats into state to avoid a clone).
        let duration = scan_start.elapsed();
        let summary = ScanSummary::from_threats(
            &all_threats,
            duration,
            modules_run,
            suppressed_count,
            &self.config.general.dedup_ttl,
        );
        output::print_scan_summary(&summary);

        // Print the full threat table when there are results.
        if !all_threats.is_empty() {
            output::print_threats_table(&all_threats);
        }

        // Print response summary if auto-respond was active.
        if auto_respond {
            output::print_response_summary(&all_threats);
        }

        // Persist all threats in shared state (move, no clone needed).
        {
            let mut state = self.state.write().await;
            state.add_threats(all_threats.clone());
        }

        Ok(all_threats)
    }

    // -----------------------------------------------------------------------
    // Daemon (watch) mode
    // -----------------------------------------------------------------------

    /// Start all modules in watch (daemon) mode. Each module runs in its own
    /// task, periodically calling scan() and forwarding detected threats
    /// through a channel to the central event processing loop.
    ///
    /// Blocks until the `cancel` token is triggered (e.g. via SIGINT/SIGTERM).
    pub async fn run_daemon(&self, cancel: CancellationToken) -> Result<()> {
        if self.config.response.desktop_notifications {
            if let Some(hint) = crate::response::notify::missing_setuid_hint() {
                warn!("Desktop notifications will not arrive: {hint}");
            }
        }
        output::print_banner();
        info!("Starting daemon mode");

        println!(
            "\n  {} Daemon is running. Modules scan on their [general.scan_intervals].",
            "ACTIVE".green().bold()
        );
        println!("  Press Ctrl+C to stop.\n");

        {
            let mut state = self.state.write().await;
            state.daemon_running = true;
        }

        // Channel for modules to send threats to the central handler.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ThreatEvent>(512);

        // Spawn a watch task for each module. Modules with a real watch()
        // implementation (e.g. file_integrity with inotify) use native
        // watching; others run a periodic scan loop at their configured
        // [general.scan_intervals] period (auth/web 2s, network/process 15s,
        // threat_intel 30s, others 60s).
        let mut tasks = Vec::new();
        for module in &self.modules {
            let module = Arc::clone(module);
            let module_tx = tx.clone();
            let module_cancel = cancel.clone();
            let module_name = module.name().to_string();

            info!(module = %module_name, supports_watch = module.supports_watch(), "Starting watch task");

            if module.supports_watch() {
                // Use the module's native watch implementation.
                tasks.push(tokio::spawn(async move {
                    // Early exit if already cancelled (avoids lingering blocking tasks).
                    if module_cancel.is_cancelled() {
                        return;
                    }
                    info!(module = %module_name, "Using native watch mode");
                    if let Err(e) = module.watch(module_tx, module_cancel).await {
                        error!(module = %module_name, error = %e, "Watch task failed");
                    }
                }));
            } else {
                // Fallback: periodic scan loop.
                let scan_interval = self.config.general.scan_interval_for(&module_name);
                tasks.push(tokio::spawn(async move {
                    info!(
                        module = %module_name,
                        interval_secs = scan_interval.as_secs(),
                        "Watch task started (periodic scan loop)"
                    );
                    let mut interval = tokio::time::interval(scan_interval);
                    // A scan slower than the period delays the next tick
                    // instead of firing a burst of catch-up scans.
                    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

                    loop {
                        tokio::select! {
                            _ = module_cancel.cancelled() => {
                                info!(module = %module_name, "Watch task cancelled");
                                break;
                            }
                            _ = interval.tick() => {
                                // Per-tick: debug, or a 2s interval floods journald.
                                debug!(module = %module_name, "Running periodic scan");
                                let Some(result) = supervised_scan(&module, &module_name).await else {
                                    continue;
                                };
                                match result {
                                    Ok(threats) => {
                                        if !threats.is_empty() {
                                            info!(
                                                module = %module_name,
                                                count = threats.len(),
                                                "Daemon scan found {} threat(s)",
                                                threats.len()
                                            );
                                        }
                                        for threat in threats {
                                            if module_tx.send(threat).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        error!(
                                            module = %module_name,
                                            error = %e,
                                            "Periodic scan failed"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }));
            }
        }

        // Health notices from the Cloudflare sync task (it exits on cancel).
        let cloudflare_tx = self.config.cloudflare.enabled.then(|| tx.clone());

        // Drop the master sender so the channel closes when all tasks exit.
        drop(tx);

        // Central event processing loop with TTL-aware deduplication.
        let dedup_ttl = Scheduler::parse_duration(&self.config.general.dedup_ttl)
            .unwrap_or(std::time::Duration::from_secs(3600));
        let dedup_enabled = dedup_ttl.as_secs() > 0;
        let ttl_chrono =
            chrono::Duration::from_std(dedup_ttl).unwrap_or(chrono::Duration::hours(1));

        let mut seen = self.storage.load_seen_threats().unwrap_or_default();
        // Prune stale entries on startup.
        Storage::prune_seen_threats(&mut seen, std::time::Duration::from_secs(86400));
        let mut suppressed_since_last_log: usize = 0;
        let mut last_suppression_log = Instant::now();

        // v4.2: CLI block/unblock requests (`aegis block` with the daemon up).
        let control_dir =
            crate::core::control::control_dir(&resolve_path(&self.config.general.data_dir));
        let my_uid = nix::unistd::geteuid().as_raw();
        let mut control_interval = tokio::time::interval(std::time::Duration::from_secs(1));
        control_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Housekeeping timer: runs every 5 minutes to prune memory and expire blocks.
        let mut housekeeping_interval = tokio::time::interval(std::time::Duration::from_secs(300));
        // Don't fire immediately on startup.
        housekeeping_interval.tick().await;

        // v4: mirror the active block list into an nginx geo map for sites
        // behind a CDN/reverse proxy (kernel blocks can't reach those).
        if self.config.response.nginx_blocklist.enabled {
            tasks.push(spawn_nginx_blocklist_sync(
                &self.config.response.nginx_blocklist,
                Arc::clone(&self.state),
                cancel.clone(),
            ));
        }

        // v4.1: mirror the block list to Cloudflare's edge (opt-in).
        if let Some(events) = cloudflare_tx {
            tasks.push(spawn_cloudflare_sync(
                &self.config,
                Arc::clone(&self.state),
                events,
                cancel.clone(),
            ));
        }

        info!("Event processing loop started");
        let mut events_open = true;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    info!("Daemon shutdown requested");
                    break;
                }
                _ = control_interval.tick() => {
                    for req in crate::core::control::take(&control_dir, my_uid, Utc::now()) {
                        let ack = self.apply_control(req).await;
                        if let Err(e) = crate::core::control::answer(&control_dir, &ack) {
                            warn!(error = %e, "Cannot answer CLI request");
                        }
                    }
                }
                _ = housekeeping_interval.tick() => {
                    crate::core::control::sweep_acks(&control_dir, std::time::Duration::from_secs(600));
                    // Cap in-memory threats
                    {
                        let mut state = self.state.write().await;
                        let evicted = state.cap_threats();
                        // v4 F3 fix: remove expired blocks from the firewall
                        // too, not just from state (any backend).
                        let expired_ips = state.expire_blocks_collect();
                        for ip in &expired_ips {
                            if let Err(e) = self.response_engine.unblock_ip_firewall(ip) {
                                tracing::debug!(ip = %ip, error = %e, "Expired block not removed from firewall (already gone?)");
                            }
                        }
                        let expired = expired_ips.len();
                        if evicted > 0 {
                            info!(evicted, "Housekeeping: trimmed in-memory threats");
                        }
                        if expired > 0 {
                            info!(expired, "Housekeeping: removed expired IP blocks");
                            if let Err(e) = self.storage.save_block_list(&state.blocked_ips) {
                                warn!(error = %e, "Failed to persist block list after expiry");
                            }
                        }

                        // v2.6.0 Bucket D: drift detection between the persisted
                        // block list and the live AEGIS_BLOCK firewall chain.
                        // Runs every 5 min (every housekeeping tick). The
                        // `reconcile_interval_minutes` config field is reserved
                        // for future dedicated scheduling; for now, 5 min gives
                        // us fast detection of manual tampering without much
                        // overhead (iptables -S subprocess completes in <100ms
                        // even for chains with thousands of rules).
                        let report = self.response_engine.reconcile_firewall_state(&mut state);
                        if !report.is_in_sync() {
                            warn!(
                                persisted = report.persisted_count,
                                firewall = report.firewall_count,
                                missing = report.missing_from_firewall.len(),
                                orphaned = report.orphaned_in_firewall.len(),
                                auto_reconciled = report.auto_reconciled,
                                "Housekeeping: firewall drift detected"
                            );
                            // If auto-reconcile fixed missing rules, persist the
                            // block list so restart is consistent.
                            if report.auto_reconciled {
                                if let Err(e) = self.storage.save_block_list(&state.blocked_ips) {
                                    warn!(error = %e, "Failed to persist block list after reconcile");
                                }
                            }
                        }
                    }
                    // Prune expired blocks from disk
                    if let Err(e) = self.storage.prune_expired_blocks() {
                        warn!(error = %e, "Failed to prune expired blocks from disk");
                    }
                    // Prune stale seen-threats
                    Storage::prune_seen_threats(&mut seen, std::time::Duration::from_secs(86400));
                    if let Err(e) = self.storage.save_seen_threats(&seen) {
                        warn!(error = %e, "Failed to persist seen threats during housekeeping");
                    }
                    // Prune and persist strike history
                    {
                        let mut state = self.state.write().await;
                        let window = Scheduler::parse_duration(&self.config.response.repeat_offender_window)
                            .map(|d| chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(30)))
                            .unwrap_or(chrono::Duration::days(30));
                        let pruned = state.prune_strikes(window, self.config.response.max_strike_records);
                        if pruned > 0 {
                            info!(pruned, "Housekeeping: pruned old strike records");
                        }
                        if let Err(e) = self.storage.save_strike_history(&state.strike_history) {
                            warn!(error = %e, "Failed to persist strike history during housekeeping");
                        }
                    }
                    info!("Housekeeping cycle complete");
                }
                maybe_threat = rx.recv(), if events_open => {
                    match maybe_threat {
                        Some(threat) => {
                            // v4 WP-C: score before dedup, so repeated low-confidence
                            // signals accumulate even when their alerts are suppressed.
                            self.observe_reputation(&threat).await;
                            let fingerprint = threat_fingerprint(&threat);
                            let now = Utc::now();

                            // TTL-aware dedup: suppress if seen within TTL window.
                            if dedup_enabled {
                                if let Some(entry) = seen.get(&fingerprint) {
                                    if entry.last_seen >= now - ttl_chrono {
                                        // Update count and skip processing.
                                        if let Some(entry) = seen.get_mut(&fingerprint) {
                                            entry.last_seen = now;
                                            entry.count += 1;
                                        }
                                        suppressed_since_last_log += 1;

                                        // Log a suppression summary every 60 seconds.
                                        if last_suppression_log.elapsed() >= std::time::Duration::from_secs(60) {
                                            info!(
                                                suppressed = suppressed_since_last_log,
                                                "Suppressed {} duplicate threat(s) in the last 60s",
                                                suppressed_since_last_log
                                            );
                                            suppressed_since_last_log = 0;
                                            last_suppression_log = Instant::now();
                                        }
                                        continue;
                                    }
                                }
                            }

                            // Record in seen map.
                            let entry = seen.entry(fingerprint).or_insert_with(|| SeenEntry {
                                first_seen: now,
                                last_seen: now,
                                count: 0,
                                responded: false,
                            });
                            entry.last_seen = now;
                            entry.count += 1;

                            self.handle_daemon_threat(threat).await;
                        }
                        None => {
                            // No scanner left (or none configured). Keep
                            // running: block expiry, the nginx/Cloudflare
                            // syncs and CLI requests still need the daemon.
                            warn!("All module senders closed; daemon keeps enforcing blocks");
                            events_open = false;
                        }
                    }
                }
            }
        }

        // Wait for all watch tasks to finish, with a timeout to prevent
        // hanging on stuck tasks (e.g. inotify on NFS mount).
        for (i, task) in tasks.into_iter().enumerate() {
            match tokio::time::timeout(std::time::Duration::from_secs(5), task).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => warn!(task = i, error = %e, "Watch task panicked during shutdown"),
                Err(_) => warn!(task = i, "Watch task did not exit within 5s, abandoning"),
            }
        }

        {
            let mut state = self.state.write().await;
            state.daemon_running = false;
            state.reputation.persist(Utc::now());
        }

        // Persist seen-threats, block list, and strike history on shutdown.
        if let Err(e) = self.storage.save_seen_threats(&seen) {
            warn!(error = %e, "Failed to persist seen threats on shutdown");
        }
        self.persist_block_list().await;
        {
            let state = self.state.read().await;
            if let Err(e) = self.storage.save_strike_history(&state.strike_history) {
                warn!(error = %e, "Failed to persist strike history on shutdown");
            }
        }

        info!("Daemon shutdown complete");
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    /// Process a single threat event received during daemon mode.
    async fn handle_daemon_threat(&self, mut threat: ThreatEvent) {
        info!(
            id = %threat.id,
            threat_type = %threat.threat_type,
            severity = %threat.severity,
            "Received threat event in daemon loop"
        );

        // Print to terminal so the operator sees it in real time.
        output::print_threat(&threat);

        // Publish to the event bus for subscribers (alerting, logging, etc.).
        self.event_bus.try_publish(threat.clone());

        // Auto-respond if the response engine is enabled.
        if self.config.response.enabled {
            let action = self.response_engine.determine_action(&threat);
            let trust = self.apply_trust(&mut threat, &action);
            if matches!(trust, TrustOutcome::BlockSkipped) {
                println!(
                    "    {} trusted IP, block skipped",
                    "RESPONSE:".yellow().bold()
                );
            } else if action != ResponseAction::Log {
                // v4: crawler rDNS verification, once per event, before the
                // state lock is taken (crawler UAs only, bounded, cached).
                self.response_engine
                    .prefetch_crawler_verification(&threat)
                    .await;
                let mut state = self.state.write().await;
                let was_blocked = threat.source_ip.is_some_and(|ip| state.is_ip_blocked(&ip));
                let subject = trust.subject().unwrap_or(&threat);
                match self.response_engine.respond(subject, &mut state).await {
                    Ok(msg) => {
                        info!(action = %msg, "Auto-response executed");
                        threat.auto_responded = true;
                        threat
                            .details
                            .insert("response_action".to_string(), trust.action_label(&action));
                        println!("    {} {}", "RESPONSE:".green().bold(), msg);
                        // WP-E: fire-and-forget AbuseIPDB report (opt-in). A
                        // block "installed" iff the IP became blocked just now.
                        let installed = !was_blocked
                            && threat.source_ip.is_some_and(|ip| state.is_ip_blocked(&ip));
                        self.abuseipdb.submit(
                            &state.config.abuseipdb,
                            &state.config.response,
                            &threat,
                            installed.into(),
                        );
                    }
                    Err(e) => error!(error = %e, "Auto-response failed"),
                }
            }
        }

        // v4.2: health problems (failing integration, unprotected nginx site)
        // and v4.3 serious integrity findings need a human: pop them on the
        // desktop. Off the async runtime.
        if self.config.response.desktop_notifications
            && crate::response::notify::needs_attention(&threat)
        {
            let ev = threat.clone();
            tokio::task::spawn_blocking(move || {
                crate::response::notify::notify_attention(&ev);
            });
        }

        // Write threat to the JSONL log.
        if let Err(e) = self.storage.append_threat(&threat) {
            warn!(error = %e, "Failed to write threat to JSONL log");
        }

        // Send alerts (email, webhook, etc.).
        if let Err(e) = self.alert_manager.alert(&threat).await {
            warn!(error = %e, "Alert delivery failed");
        }

        // Store the threat in shared state and persist strike history.
        {
            let mut state = self.state.write().await;
            state.add_threat(threat);
            if let Err(e) = self.storage.save_strike_history(&state.strike_history) {
                warn!(error = %e, "Failed to persist strike history after auto-respond");
            }
        }
    }

    /// v4 WP-C: feed an inbound event into the reputation engine. When the
    /// updated score crosses the threshold and the event's own action would
    /// not block, the synthesized `ReputationBlock` runs through the normal
    /// daemon path (`respond()`: whitelist, safety pin, trusted IPs, strikes,
    /// AbuseIPDB, notifications).
    ///
    /// Threat-feed listing (any enabled feed, max weight) adds a one-off
    /// `threat_feed` bonus to the score before the event itself is scored.
    async fn observe_reputation(&self, threat: &ThreatEvent) {
        let Some(ip) = threat.source_ip else {
            return;
        };
        let action = self.response_engine.determine_action(threat);
        let event_blocks = self.config.response.enabled
            && matches!(action, ResponseAction::Block | ResponseAction::BlockAndKill);
        let synthesized = {
            let mut state = self.state.write().await;
            let now = Utc::now();
            let ip_blocked = state.is_ip_blocked(&ip);
            let feed_weight = state.threat_intel.as_ref().and_then(|l| l.lookup(&ip));
            if let Some(w) = feed_weight {
                let pts = state.reputation.note_feed_listing(threat, w, now);
                if pts > 0.0 {
                    tracing::debug!(ip = %ip, feed_weight = w, points = pts, "Threat-feed listing added to reputation");
                }
            }
            let ev = state
                .reputation
                .evaluate(threat, now, event_blocks, ip_blocked);
            state.reputation.maybe_persist(now);
            ev
        };
        if let Some(ev) = synthesized {
            info!(ip = %ip, description = %ev.description, "Reputation threshold crossed");
            self.handle_daemon_threat(ev).await;
        }
    }

    /// Run the response engine against each threat, mutating each threat's
    /// `auto_responded` flag when an action is taken.
    async fn auto_respond(&self, threats: &mut [ThreatEvent]) {
        // v4: crawler verification (DNS) once per event, before the lock.
        for threat in threats.iter() {
            self.response_engine
                .prefetch_crawler_verification(threat)
                .await;
        }
        let mut state = self.state.write().await;

        for threat in threats.iter_mut() {
            let action = self.response_engine.determine_action(threat);
            let trust = self.apply_trust(threat, &action);
            if action == ResponseAction::Log || matches!(trust, TrustOutcome::BlockSkipped) {
                continue;
            }

            let subject = trust.subject().unwrap_or(threat);
            match self.response_engine.respond(subject, &mut state).await {
                Ok(msg) => {
                    info!(
                        threat_id = %threat.id,
                        action = %msg,
                        "Auto-response executed"
                    );
                    threat.auto_responded = true;
                    threat
                        .details
                        .insert("response_action".to_string(), trust.action_label(&action));
                }
                Err(e) => {
                    error!(
                        threat_id = %threat.id,
                        error = %e,
                        "Auto-response failed"
                    );
                }
            }
        }
    }

    /// v4 WP-B: a source IP with a recent successful SSH login from a public
    /// address (journald-attested, see `util::trusted_ips`) is never
    /// auto-blocked. Only the AUTO-BLOCK part of a decision is affected:
    /// * `Block` -> skipped; the threat is tagged `trusted_ip: true`,
    ///   `response_action: alert`, and alerting still runs.
    /// * `BlockAndKill` -> the kill still runs, on a copy of the threat
    ///   without `source_ip` (so the response engine cannot block it);
    ///   tagged `trusted_ip: true`, `response_action: kill`.
    /// * Every other action, and untrusted IPs, are unchanged.
    fn apply_trust(&self, threat: &mut ThreatEvent, action: &ResponseAction) -> TrustOutcome {
        if !matches!(action, ResponseAction::Block | ResponseAction::BlockAndKill) {
            return TrustOutcome::Untrusted;
        }
        let Some(ip) = threat.source_ip else {
            return TrustOutcome::Untrusted;
        };
        if !self.trusted_ips.is_trusted(&ip) {
            return TrustOutcome::Untrusted;
        }
        info!(ip = %ip, threat_type = %threat.threat_type, action = %action, "Trusted IP (recent successful login): auto-block suppressed");
        threat
            .details
            .insert("trusted_ip".to_string(), "true".to_string());
        if *action == ResponseAction::BlockAndKill {
            let mut kill_only = threat.clone();
            kill_only.source_ip = None;
            return TrustOutcome::KillOnly(Box::new(kill_only));
        }
        threat
            .details
            .insert("response_action".to_string(), "alert".to_string());
        TrustOutcome::BlockSkipped
    }

    /// Save the current block list to disk.
    async fn persist_block_list(&self) {
        let state = self.state.read().await;
        if let Err(e) = self.storage.save_block_list(&state.blocked_ips) {
            warn!(error = %e, "Failed to persist block list to disk");
        } else if !state.blocked_ips.is_empty() {
            info!(count = state.blocked_ips.len(), "Block list saved to disk");
        }
    }
}

/// Result of the trusted-IP check for one response decision.
enum TrustOutcome {
    /// Not trusted (or not a blocking action): respond normally.
    Untrusted,
    /// Trusted IP and a plain `Block`: skip the response engine.
    BlockSkipped,
    /// Trusted IP and `BlockAndKill`: respond with this IP-less copy so only
    /// the kill runs.
    KillOnly(Box<ThreatEvent>),
}

impl TrustOutcome {
    /// The event to hand to the response engine instead of the original.
    fn subject(&self) -> Option<&ThreatEvent> {
        match self {
            TrustOutcome::KillOnly(t) => Some(t),
            _ => None,
        }
    }

    fn action_label(&self, action: &ResponseAction) -> String {
        match self {
            TrustOutcome::KillOnly(_) => ResponseAction::Kill.to_string(),
            _ => action.to_string(),
        }
    }
}

/// Compute a deduplication fingerprint for a threat event.
/// Format: "threat_type|source_ip|target", plus "|local_exe|severity" for
/// C2 beacons: the detector reports a beacon once per level itself, so an
/// escalation (Medium -> High -> Critical) must not be swallowed, and a
/// beacon from one program must not hide another program's beacon to the
/// same endpoint.
fn threat_fingerprint(threat: &ThreatEvent) -> String {
    let base = format!(
        "{}|{}|{}",
        threat.threat_type,
        threat
            .source_ip
            .map(|ip| ip.to_string())
            .unwrap_or_default(),
        threat.target.as_deref().unwrap_or("")
    );
    if threat.threat_type == crate::core::threat::ThreatType::C2Beacon {
        let exe = threat.details.get("local_exe").map_or("", String::as_str);
        format!("{base}|{exe}|{}", threat.severity)
    } else {
        base
    }
}

/// Spawn the periodic (10 s) nginx blocklist sync task. File IO and the
/// reload command run on the blocking pool.
fn spawn_nginx_blocklist_sync(
    cfg: &crate::config::schema::NginxBlocklistConfig,
    state: Arc<RwLock<AppState>>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    use crate::response::nginx_blocklist::NginxBlocklist;
    let Some(nb) = NginxBlocklist::new(cfg, crate::response::runner::system_runner()) else {
        return tokio::spawn(async {});
    };
    let nb = Arc::new(std::sync::Mutex::new(nb));
    info!(path = %cfg.path, "nginx blocklist sync enabled");
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    let now = Utc::now();
                    let ips: std::collections::BTreeSet<std::net::IpAddr> = {
                        let st = state.read().await;
                        st.blocked_ips
                            .values()
                            .filter(|e| e.expires_at.is_none_or(|x| x > now))
                            .map(|e| e.ip)
                            .collect()
                    };
                    let nb = Arc::clone(&nb);
                    let res = tokio::task::spawn_blocking(move || {
                        nb.lock()
                            .map_err(|_| anyhow::anyhow!("nginx blocklist lock poisoned"))?
                            .sync(&ips, Instant::now())
                    })
                    .await;
                    match res {
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => warn!(error = %e, "nginx blocklist sync failed"),
                        Err(e) => warn!(error = %e, "nginx blocklist sync task panicked"),
                    }
                }
            }
        }
    })
}

/// Push the active block list to the configured Cloudflare accounts.
/// Runs on its own task; failures are logged and never affect local blocking.
fn spawn_cloudflare_sync(
    config: &crate::config::schema::AegisConfig,
    state: Arc<RwLock<AppState>>,
    events: tokio::sync::mpsc::Sender<ThreatEvent>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    use crate::response::cloudflare::{
        desired_items, never_push_nets, EdgeSync, HealthTracker, HttpTransport,
    };
    let cfg = config.cloudflare.clone();
    let never = never_push_nets(config);
    let transport = match HttpTransport::new() {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, "Cloudflare edge sync disabled");
            return tokio::spawn(async {});
        }
    };
    let interval = std::time::Duration::from_secs(cfg.interval_secs.max(10));
    let max_items = cfg.max_items;
    let mut sync = EdgeSync::new(cfg, transport);
    let mut health = HealthTracker::default();
    info!("Cloudflare edge sync enabled");
    tokio::spawn(async move {
        // Let the startup restore finish first.
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(std::time::Duration::from_secs(15)) => {}
        }
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    let desired = {
                        let st = state.read().await;
                        desired_items(&st.blocked_ips, &never, max_items, Utc::now())
                    };
                    if sync.needs_pass(&desired, Instant::now()) {
                        let reports = tokio::select! {
                            _ = cancel.cancelled() => break,
                            r = sync.pass(&desired, Instant::now()) => r,
                        };
                        // v4.2: dashboard status + alerts when the edge
                        // stops being updated (expired/revoked token, ...).
                        let now = Utc::now();
                        for rep in &reports {
                            let (status, notice) = health.observe(rep, Instant::now(), now);
                            state
                                .write()
                                .await
                                .health
                                .insert(format!("cloudflare:{}", rep.account), status);
                            if let Some(n) = notice {
                                let ev = ThreatEvent::new(
                                    crate::core::threat::ThreatType::IntegrationFailure,
                                    "cloudflare",
                                    &n.message,
                                )
                                .with_severity(n.severity)
                                // Unique target: the engine's duplicate filter
                                // must not swallow a reminder or "resolved".
                                .with_target(format!(
                                    "cloudflare:{}:{}",
                                    rep.account,
                                    now.timestamp()
                                ))
                                .with_detail("account", rep.account.clone());
                                let _ = events.send(ev).await;
                            }
                        }
                    }
                }
            }
        }
    })
}

/// Run one scan in its own task. A panic (a parser bug on hostile input) is
/// logged and gives None, so the caller's loop keeps running instead of the
/// module going dark until the next daemon restart.
async fn supervised_scan(
    module: &Arc<dyn crate::modules::ScanModule>,
    name: &str,
) -> Option<anyhow::Result<Vec<ThreatEvent>>> {
    let m = Arc::clone(module);
    match tokio::spawn(async move { m.scan().await }).await {
        Ok(r) => Some(r),
        Err(e) => {
            error!(
                module = %name,
                panicked = e.is_panic(),
                "Periodic scan aborted; skipping this scan (the module keeps running)"
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_fingerprint_separates_programs_and_levels() {
        use crate::core::threat::{ThreatSeverity, ThreatType};
        let ev = |exe: &str, sev: ThreatSeverity| {
            ThreatEvent::new(ThreatType::C2Beacon, "network", "beacon")
                .with_source_ip("66.33.60.35".parse().unwrap())
                .with_target("66.33.60.35:443")
                .with_detail("local_exe", exe)
                .with_severity(sev)
        };
        let a = threat_fingerprint(&ev("/usr/bin/a", ThreatSeverity::Medium));
        assert_eq!(
            a,
            threat_fingerprint(&ev("/usr/bin/a", ThreatSeverity::Medium))
        );
        // An escalation is a new event to the duplicate filter ...
        assert_ne!(
            a,
            threat_fingerprint(&ev("/usr/bin/a", ThreatSeverity::High))
        );
        // ... and so is another program beaconing to the same endpoint.
        assert_ne!(a, threat_fingerprint(&ev("/tmp/b", ThreatSeverity::Medium)));
        // Other types keep the old format.
        let other = ThreatEvent::new(ThreatType::PortScan, "network", "x")
            .with_target("t")
            .with_severity(ThreatSeverity::High);
        assert_eq!(
            threat_fingerprint(&other),
            "Port Scan||t".replace("Port Scan", &ThreatType::PortScan.to_string())
        );
    }

    /// Helper: create a config with an empty temp data dir so tests don't
    /// load real threat/block data from ~/.aegis.
    fn test_config() -> (AegisConfig, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = AegisConfig::default();
        config.general.data_dir = tmp.path().to_string_lossy().to_string();
        // Hermetic: never audit the build host's /etc/nginx.
        config.nginx_audit.enabled = false;
        // Nor hash its system files / write a baseline into ~/.aegis.
        config.file_integrity.enabled = false;
        (config, tmp)
    }

    #[tokio::test]
    async fn test_engine_creation() {
        let (config, _tmp) = test_config();
        let engine = Engine::new(config);

        // Default config enables all 6 modules.
        assert!(!engine.modules.is_empty());

        let state = engine.state.read().await;
        assert_eq!(state.threats.len(), 0);
        assert!(!state.daemon_running);
    }

    #[tokio::test]
    async fn test_engine_scan_all_modules() {
        let (config, _tmp) = test_config();
        let engine = Engine::new(config);

        // Run scan without auto-respond, no filter (all modules).
        let threats = engine.run_scan(None, false).await.unwrap();

        // Modules now produce real results on a live system.
        let state = engine.state.read().await;
        assert!(!state.modules_run.is_empty());
        assert_eq!(state.stats.scans_run, 1);
        assert_eq!(state.stats.threats_found, threats.len() as u64);
    }

    #[tokio::test]
    async fn test_engine_scan_filtered() {
        let config = AegisConfig::default();
        let engine = Engine::new(config);

        let filter = Some(vec!["network".to_string()]);
        let threats = engine.run_scan(filter, false).await.unwrap();

        // Threats may or may not be empty depending on the live system state.
        let _ = threats;

        let state = engine.state.read().await;
        assert!(state.modules_run.contains("network"));
        // Other modules should not have been run.
        assert!(!state.modules_run.contains("auth"));
    }

    #[tokio::test]
    async fn test_engine_daemon_cancellation() {
        let config = AegisConfig::default();
        let engine = Engine::new(config);
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();

        // Cancel immediately so the daemon exits right away.
        cancel_clone.cancel();

        let result = engine.run_daemon(cancel).await;
        assert!(result.is_ok());

        let state = engine.state.read().await;
        assert!(!state.daemon_running);
    }

    /// v4.2: `aegis block`/`unblock` with the daemon running go through the
    /// control mailbox and change the daemon's own state (which the nginx and
    /// Cloudflare syncs follow), and the unblock resets reputation.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_running_daemon_applies_cli_requests() {
        use crate::core::control::{control_dir, submit, wait, ControlOp, WaitOutcome};
        let (mut config, tmp) = test_config();
        config.general.modules.clear();
        config.response.dry_run = true; // never touch the host firewall
        let engine = Arc::new(Engine::new(config));
        let cancel = CancellationToken::new();
        let daemon = {
            let (e, c) = (Arc::clone(&engine), cancel.clone());
            tokio::spawn(async move { e.run_daemon(c).await })
        };
        let dir = control_dir(tmp.path());
        let ip: std::net::IpAddr = "203.0.113.77".parse().unwrap();
        let ask = |op| {
            let dir = dir.clone();
            tokio::task::spawn_blocking(move || {
                let id = submit(&dir, op).unwrap();
                wait(&dir, &id, std::time::Duration::from_secs(10))
            })
        };

        let WaitOutcome::Answered(a) = ask(ControlOp::Block {
            ip,
            expires_at: None,
            reason: "manual".into(),
        })
        .await
        .unwrap() else {
            panic!(
                "daemon did not answer the block: {:?}",
                std::fs::read_dir(&dir)
                    .map(|r| r.flatten().map(|e| e.file_name()).collect::<Vec<_>>())
            )
        };
        assert!(a.ok && a.changed, "{a:?}");
        assert!(engine.state.read().await.blocked_ips.contains_key(&ip));
        engine
            .state
            .write()
            .await
            .reputation
            .add(ip, "sql_injection", 50.0, Utc::now());

        let WaitOutcome::Answered(a) = ask(ControlOp::Unblock { ip }).await.unwrap() else {
            panic!("daemon did not answer the unblock")
        };
        assert!(a.ok && a.changed, "{a:?}");
        {
            let st = engine.state.read().await;
            assert!(!st.blocked_ips.contains_key(&ip));
            assert_eq!(st.reputation.score(&ip, Utc::now()), 0.0, "clean slate");
        }
        // Saved too: a restart must not bring it back.
        let saved = Storage::new(tmp.path())
            .load_block_list()
            .unwrap_or_default();
        assert!(!saved.contains_key(&ip));

        let WaitOutcome::Answered(a) = ask(ControlOp::Unblock { ip }).await.unwrap() else {
            panic!("no answer")
        };
        assert!(a.ok && !a.changed && a.message.contains("not in the block list"));

        cancel.cancel();
        daemon.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_register_module() {
        use crate::config::schema::NetworkConfig;
        use crate::modules::network::NetworkModule;

        let mut config = AegisConfig::default();
        config.general.modules.clear(); // Start with no modules
        config.nginx_audit.enabled = false; // runs outside the modules list
        let mut engine = Engine::new(config);
        assert!(engine.modules.is_empty());

        engine.register_module(Box::new(NetworkModule::new(NetworkConfig::default())));
        assert_eq!(engine.modules.len(), 1);
        assert_eq!(engine.modules[0].name(), "network");
    }

    #[tokio::test]
    async fn test_trusted_ip_downgrades_block_to_alert() {
        use crate::core::threat::ThreatType;
        use crate::util::trusted_ips::TrustedIps;

        let (config, tmp) = test_config();
        let engine = Engine::new(config);
        let trusted: std::net::IpAddr = "8.8.8.8".parse().unwrap();
        let other: std::net::IpAddr = "9.9.9.9".parse().unwrap();

        let mut store = TrustedIps::default();
        store.mark(trusted, "chris", Utc::now(), 30);
        store.save(&TrustedIps::path_in(tmp.path())).unwrap();

        let bf = |ip| ThreatEvent::new(ThreatType::BruteForce, "auth", "bf").with_source_ip(ip);

        let mut t = bf(trusted);
        assert!(matches!(
            engine.apply_trust(&mut t, &ResponseAction::Block),
            TrustOutcome::BlockSkipped
        ));
        assert_eq!(
            t.details.get("trusted_ip").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            t.details.get("response_action").map(String::as_str),
            Some("alert")
        );

        // BlockAndKill: only the block is suppressed; the kill runs on an
        // IP-less copy.
        let mut t = bf(trusted);
        let out = engine.apply_trust(&mut t, &ResponseAction::BlockAndKill);
        let subject = out.subject().expect("kill-only subject");
        assert_eq!(subject.source_ip, None);
        assert_eq!(t.source_ip, Some(trusted));
        assert_eq!(out.action_label(&ResponseAction::BlockAndKill), "kill");
        assert_eq!(
            t.details.get("trusted_ip").map(String::as_str),
            Some("true")
        );

        // Non-blocking actions and untrusted IPs are untouched.
        for action in [
            ResponseAction::Alert,
            ResponseAction::Kill,
            ResponseAction::Log,
        ] {
            let mut t = bf(trusted);
            assert!(matches!(
                engine.apply_trust(&mut t, &action),
                TrustOutcome::Untrusted
            ));
            assert!(!t.details.contains_key("trusted_ip"));
        }
        let mut t = bf(other);
        assert!(matches!(
            engine.apply_trust(&mut t, &ResponseAction::Block),
            TrustOutcome::Untrusted
        ));
        assert!(!t.details.contains_key("trusted_ip"));
    }

    /// v4 WP-C end-to-end: web log lines -> web module events (daemon
    /// path) -> reputation (before dedup) -> synthesized ReputationBlock ->
    /// respond(). dry_run keeps the firewall and notifications untouched.
    #[tokio::test]
    async fn test_daemon_web_reputation_end_to_end() {
        use crate::core::threat::ThreatType;

        let (mut config, tmp) = test_config();
        config.general.modules = vec!["web".to_string()];
        config.response.dry_run = true;
        config.response.desktop_notifications = false;
        config.alerting.log_file = tmp.path().join("alerts.jsonl").to_string_lossy().into();
        let log = tmp.path().join("access.log");
        let line = |ip: &str, path: &str, status: u16, sec: u32| {
            format!(
                "{ip} - - [20/Dec/2026:10:00:{sec:02} +0000] \"GET {path} HTTP/1.1\" {status} 0 \"-\" \"Mozilla/5.0\"\n"
            )
        };
        let mut text = String::new();
        // Three refused probe paths: 3 x 35 = 105 (scanner_probe alone is "alert").
        for (i, p) in ["/admin", "/phpmyadmin/", "/wp-login.php"]
            .iter()
            .enumerate()
        {
            text.push_str(&line("203.0.113.50", p, 404, i as u32));
        }
        // Six 444s from the default-deny vhost: 6 x 20 = 120.
        for i in 0..6 {
            text.push_str(&line("198.51.100.52", "/", 444, i));
        }
        // A sensitive-file grab blocks directly (zero tolerance).
        text.push_str(&line("203.0.113.51", "/.env", 404, 9));
        // A real user of the /console app: never blocked.
        for i in 0..20 {
            text.push_str(&line("198.51.100.53", "/console/sign-up", 200, 10 + i));
        }
        std::fs::write(&log, text).unwrap();
        config.web.access_log_paths = vec![log.to_string_lossy().into()];

        let engine = Engine::new(config);
        let cancel = CancellationToken::new();
        let state = engine.state();
        let watcher = {
            let cancel = cancel.clone();
            async move {
                for _ in 0..100 {
                    let n = state
                        .read()
                        .await
                        .threats
                        .iter()
                        .filter(|t| t.threat_type == ThreatType::ReputationBlock)
                        .count();
                    if n >= 2 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                cancel.cancel();
            }
        };
        let (res, ()) = tokio::join!(engine.run_daemon(cancel.clone()), watcher);
        res.unwrap();

        let state = engine.state.read().await;
        let rep_blocks: Vec<&ThreatEvent> = state
            .threats
            .iter()
            .filter(|t| t.threat_type == ThreatType::ReputationBlock)
            .collect();
        let ips: std::collections::BTreeSet<String> = rep_blocks
            .iter()
            .map(|t| t.source_ip.unwrap().to_string())
            .collect();
        assert_eq!(
            ips,
            ["198.51.100.52", "203.0.113.50"]
                .iter()
                .map(|s| s.to_string())
                .collect()
        );
        for t in &rep_blocks {
            assert!(
                t.auto_responded,
                "ReputationBlock must go through respond()"
            );
            assert_eq!(
                t.details.get("response_action").map(String::as_str),
                Some("block")
            );
            assert!(t.description.contains("top signals"));
        }
        // The low-confidence events themselves were only alerted/logged.
        let probe = state
            .threats
            .iter()
            .find(|t| t.threat_type == ThreatType::ScannerProbe)
            .expect("scanner_probe emitted");
        assert_eq!(
            probe.details.get("response_action").map(String::as_str),
            Some("alert")
        );
        assert!(state
            .threats
            .iter()
            .any(|t| t.threat_type == ThreatType::HttpAnomaly
                && t.details.get("signal").map(String::as_str) == Some("http_444")));
        let sfp = state
            .threats
            .iter()
            .find(|t| t.threat_type == ThreatType::SensitiveFileProbe)
            .expect("sensitive_file_probe emitted in the daemon path");
        assert_eq!(
            sfp.details.get("response_action").map(String::as_str),
            Some("block")
        );
        // No reputation block for the real /console user or the direct-block IP.
        let real: std::net::IpAddr = "198.51.100.53".parse().unwrap();
        assert!(!state.threats.iter().any(|t| t.source_ip == Some(real)));
        assert!(state.reputation.score(&real, Utc::now()) == 0.0);
        // Scores were persisted on shutdown.
        assert!(tmp.path().join("reputation.json").exists());
    }

    #[tokio::test]
    async fn test_engine_state_sharing() {
        let config = AegisConfig::default();
        let engine = Engine::new(config);

        let state_handle = engine.state();
        {
            let mut state = state_handle.write().await;
            state.mark_module_run("test_module");
        }

        let state = engine.state.read().await;
        assert!(state.modules_run.contains("test_module"));
    }

    /// Counts scans; never reports threats.
    struct CountingModule {
        name: &'static str,
        scans: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ScanModule for CountingModule {
        fn name(&self) -> &str {
            self.name
        }
        async fn scan(&self) -> Result<Vec<ThreatEvent>> {
            self.scans.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn test_daemon_uses_per_module_scan_intervals() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut config, _tmp) = test_config();
        config.general.modules.clear();
        config.general.scan_intervals.insert("fast".into(), 1);
        let mut engine = Engine::new(config);
        let fast = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicUsize::new(0));
        engine.register_module(Box::new(CountingModule {
            name: "fast",
            scans: Arc::clone(&fast),
        }));
        // Unlisted module: falls back to the 60 s default.
        engine.register_module(Box::new(CountingModule {
            name: "slow",
            scans: Arc::clone(&slow),
        }));

        let cancel = CancellationToken::new();
        let stopper = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
            stopper.cancel();
        });
        engine.run_daemon(cancel).await.unwrap();

        // Ticks at t = 0, 1, 2 s.
        let f = fast.load(Ordering::SeqCst);
        assert!((2..=4).contains(&f), "fast module scanned {f} times");
        assert_eq!(slow.load(Ordering::SeqCst), 1);
    }
}

#[cfg(test)]
mod scan_supervision_tests {
    use super::*;
    use async_trait::async_trait;

    struct Flaky(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl crate::modules::ScanModule for Flaky {
        fn name(&self) -> &str {
            "flaky"
        }
        async fn scan(&self) -> anyhow::Result<Vec<ThreatEvent>> {
            let n = self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if n == 0 {
                let s = String::from("Ελ");
                // The 4.3.6 bug class: a byte slice inside a multi-byte char.
                let _ = &s[1..];
            }
            Ok(Vec::new())
        }
    }

    #[tokio::test]
    async fn a_panicking_scan_does_not_end_the_module() {
        let m: Arc<dyn crate::modules::ScanModule> =
            Arc::new(Flaky(std::sync::atomic::AtomicUsize::new(0)));
        assert!(
            supervised_scan(&m, "flaky").await.is_none(),
            "panic is contained"
        );
        assert!(
            matches!(supervised_scan(&m, "flaky").await, Some(Ok(v)) if v.is_empty()),
            "the next scan runs normally"
        );
    }
}
