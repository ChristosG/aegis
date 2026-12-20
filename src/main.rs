use std::net::IpAddr;

use anyhow::{Context, Result};
use chrono::Utc;
use clap::Parser;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use aegis::cli::args::{Cli, CloudflareAction, Commands, WhitelistAction};
use aegis::cli::{output, report};
use aegis::config::defaults::{load_or_default, resolve_path};
use aegis::config::validate;
use aegis::core::engine::Engine;
use aegis::core::state::BlockEntry;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // config-upgrade runs before the config is loaded: it must work on a
    // file the current schema cannot load yet, and its stdout (parsed by the
    // .deb postinst) must not carry daemon log lines.
    if let Commands::ConfigUpgrade { dry_run } = cli.command {
        return cmd_config_upgrade(cli.config.as_ref(), dry_run);
    }
    // setup edits the config itself and prints its own report.
    if let Commands::Setup { action } = cli.command {
        return aegis::setup::run(cli.config.as_deref(), action).await;
    }

    // -----------------------------------------------------------------------
    // Load mail credentials from env file (before config, so env vars are
    // available when AlertManager reads AEGIS_SMTP_PASSWORD).
    // -----------------------------------------------------------------------
    load_mail_env();

    // -----------------------------------------------------------------------
    // Load configuration
    // -----------------------------------------------------------------------
    let config = load_or_default(cli.config.as_ref()).context("Failed to load configuration")?;
    let config_path = aegis::config::defaults::find_config_path(cli.config.as_ref());

    // -----------------------------------------------------------------------
    // Set up tracing subscriber
    // -----------------------------------------------------------------------
    let log_level = if cli.verbose {
        "debug"
    } else {
        config.general.log_level.as_str()
    };

    let filter = EnvFilter::try_new(log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_thread_ids(false)
        .compact()
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        log_level = log_level,
        "Aegis starting"
    );

    // -----------------------------------------------------------------------
    // Ensure data directory exists
    // -----------------------------------------------------------------------
    let data_dir = resolve_path(&config.general.data_dir);
    std::fs::create_dir_all(&data_dir)
        .with_context(|| format!("Failed to create data directory: {}", data_dir.display()))?;

    // -----------------------------------------------------------------------
    // Dispatch to subcommand handler
    // -----------------------------------------------------------------------
    match cli.command {
        Commands::Scan {
            network,
            processes,
            files,
            auth,
            web,
            intel,
            dns,
            rootkit,
            ssh_session,
            auto_respond,
        } => {
            cmd_scan(
                config,
                network,
                processes,
                files,
                auth,
                web,
                intel,
                dns,
                rootkit,
                ssh_session,
                auto_respond,
            )
            .await
        }
        Commands::Watch { foreground } => cmd_watch(config, foreground).await,
        Commands::Status => cmd_status(config).await,
        Commands::Threats => cmd_threats(config).await,
        Commands::Block { ip, duration } => cmd_block(config, &ip, &duration).await,
        Commands::Unblock { ip } => cmd_unblock(config, &ip).await,
        Commands::NotifyTest => {
            match via_daemon(&config, aegis::core::control::ControlOp::NotifyTest).await? {
                Some(ack) => report_ack(&ack),
                None => {
                    anyhow::bail!("the Aegis daemon is not running (sudo systemctl start aegis)")
                }
            }
        }
        Commands::Baseline => cmd_baseline(config).await,
        Commands::Report { format, output } => cmd_report(config, &format, output.as_deref()).await,
        Commands::Check => cmd_check(config, config_path.as_deref()),
        Commands::Whitelist { action } => cmd_whitelist(config, action).await,
        Commands::Cloudflare { action } => {
            cmd_cloudflare(config, config_path.as_deref(), action).await
        }
        Commands::Fi { on, off } => cmd_fi(config, on, off).await,
        Commands::Integrity => cmd_integrity(config).await,
        Commands::Update { check, force } => cmd_update(config, check, force).await,
        Commands::InitMail => cmd_init_mail(config),
        Commands::Audit {
            profile,
            format,
            output,
        } => cmd_audit(config, &profile, &format, output.as_deref()).await,
        #[cfg(feature = "server")]
        Commands::Server {
            bind,
            tls_cert,
            tls_key,
        } => cmd_server(config, &bind, tls_cert.as_deref(), tls_key.as_deref()).await,
        Commands::ConfigUpgrade { dry_run } => cmd_config_upgrade(None, dry_run),
        Commands::Setup { .. } => unreachable!("handled before the config is loaded"),
        Commands::Init {
            skip_sysctl,
            skip_baseline,
            skip_service,
            skip_firewall_cleanup,
            skip_fail2ban,
            skip_dashboard,
        } => cmd_init(
            config,
            skip_sysctl,
            skip_baseline,
            skip_service,
            skip_firewall_cleanup,
            skip_fail2ban,
            skip_dashboard,
        ),
    }
}

/// Load AEGIS_SMTP_* credentials from /etc/aegis/mail.env or ~/.aegis/mail.env.
fn load_mail_env() {
    let candidates = [
        std::path::PathBuf::from("/etc/aegis/mail.env"),
        dirs::home_dir()
            .map(|h| h.join(".aegis/mail.env"))
            .unwrap_or_default(),
    ];

    for path in &candidates {
        if path.as_os_str().is_empty() || !path.exists() {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(path) {
            for line in content.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some((key, value)) = line.split_once('=') {
                    let key = key.trim();
                    let value = value.trim();
                    if key.starts_with("AEGIS_") {
                        // SAFETY: only setting env vars before any multi-threaded work
                        unsafe {
                            std::env::set_var(key, value);
                        }
                    }
                }
            }
        }
        break; // use first found
    }
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

/// Run a one-shot security scan.
#[allow(clippy::too_many_arguments)]
async fn cmd_scan(
    config: aegis::config::schema::AegisConfig,
    network: bool,
    processes: bool,
    files: bool,
    auth: bool,
    web: bool,
    intel: bool,
    dns: bool,
    rootkit: bool,
    ssh_session: bool,
    auto_respond: bool,
) -> Result<()> {
    let engine = Engine::new(config);

    // Build module filter from CLI flags.
    let filter = {
        let any_set =
            network || processes || files || auth || web || intel || dns || rootkit || ssh_session;
        if any_set {
            let mut modules = Vec::new();
            if network {
                modules.push("network".to_string());
            }
            if processes {
                modules.push("process".to_string());
            }
            if files {
                modules.push("file_integrity".to_string());
            }
            if auth {
                modules.push("auth".to_string());
            }
            if web {
                modules.push("web".to_string());
            }
            if intel {
                modules.push("threat_intel".to_string());
            }
            if dns {
                modules.push("dns".to_string());
            }
            if rootkit {
                modules.push("rootkit".to_string());
            }
            if ssh_session {
                modules.push("ssh_session".to_string());
            }
            Some(modules)
        } else {
            None // Run all enabled modules.
        }
    };

    let threats = engine.run_scan(filter, auto_respond).await?;

    if threats.is_empty() {
        println!(
            "\n  {}",
            colored::Colorize::green(colored::Colorize::bold(
                "No threats detected. System appears secure."
            ))
        );
    }

    Ok(())
}

/// Start the daemon in watch mode.
async fn cmd_watch(config: aegis::config::schema::AegisConfig, foreground: bool) -> Result<()> {
    if !foreground {
        eprintln!(
            "Note: Aegis daemon mode currently runs in the foreground. \
             Use --foreground or run in a systemd unit / tmux session."
        );
    }

    let engine = Engine::new(config.clone());
    let cancel = CancellationToken::new();
    let cancel_clone = cancel.clone();

    // Handle SIGINT / SIGTERM for graceful shutdown.
    tokio::spawn(async move {
        let ctrl_c = tokio::signal::ctrl_c();

        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => info!("Received SIGINT, shutting down gracefully"),
                    _ = sigterm.recv() => info!("Received SIGTERM, shutting down gracefully"),
                }
            }
            Err(e) => {
                warn!(
                    "Failed to register SIGTERM handler: {}. Falling back to SIGINT only.",
                    e
                );
                let _ = ctrl_c.await;
                info!("Received SIGINT, shutting down gracefully");
            }
        }
        cancel_clone.cancel();
    });

    // Spawn web dashboard if feature is enabled and configured.
    #[cfg(feature = "web-dashboard")]
    {
        if config.dashboard.enabled {
            let web_cancel = cancel.clone();
            let state = engine.state();
            let config_arc = std::sync::Arc::new(config.clone());
            let response_engine = engine.response_engine();
            let alert_manager = engine.alert_manager();
            let storage = engine.storage();
            let event_bus = engine.event_bus_clone();
            let dashboard_config = config.dashboard.clone();

            tokio::spawn(async move {
                if let Err(e) = aegis::web::server::start_server(
                    dashboard_config,
                    state,
                    config_arc,
                    response_engine,
                    alert_manager,
                    storage,
                    event_bus,
                    web_cancel,
                )
                .await
                {
                    tracing::error!(error = %e, "Web dashboard server failed");
                }
            });
        }
    }

    engine.run_daemon(cancel).await?;
    Ok(())
}

/// Display the current security posture.
async fn cmd_status(config: aegis::config::schema::AegisConfig) -> Result<()> {
    let data_dir = resolve_path(&config.general.data_dir);
    let storage = aegis::storage::Storage::new(&data_dir);

    // Load persisted threats into state so status reflects history.
    let engine = Engine::new(config);
    let state = engine.state();
    {
        let mut state_guard = state.write().await;
        match storage.load_threats() {
            Ok(threats) if !threats.is_empty() => {
                state_guard.add_threats(threats);
            }
            _ => {}
        }
        // Check if the daemon is actually running via systemd.
        state_guard.daemon_running = is_daemon_running();
    }
    let state_guard = state.read().await;
    output::print_status(&state_guard);
    Ok(())
}

/// Check if the aegis systemd service is active.
fn is_daemon_running() -> bool {
    std::process::Command::new("systemctl")
        .args(["is-active", "--quiet", "aegis"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// List active threat events.
async fn cmd_threats(config: aegis::config::schema::AegisConfig) -> Result<()> {
    let data_dir = resolve_path(&config.general.data_dir);
    let storage = aegis::storage::Storage::new(&data_dir);
    let threats = storage.load_threats().unwrap_or_default();

    output::print_banner();
    if threats.is_empty() {
        println!(
            "\n  {}",
            colored::Colorize::green(colored::Colorize::bold("No active threats."))
        );
    } else {
        output::print_threats_table(&threats);
    }

    Ok(())
}

/// Block an IP address manually.
async fn cmd_block(
    config: aegis::config::schema::AegisConfig,
    ip_str: &str,
    duration_str: &str,
) -> Result<()> {
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("Invalid IP address: '{}'", ip_str))?;

    let duration = aegis::core::scheduler::Scheduler::parse_duration(duration_str)
        .with_context(|| format!("Invalid duration: '{}'", duration_str))?;

    let expires_at = if duration_str == "forever" {
        None
    } else {
        Some(Utc::now() + chrono::Duration::from_std(duration)?)
    };

    let reason = format!("Manual block via CLI (duration: {})", duration_str);
    let op = aegis::core::control::ControlOp::Block {
        ip,
        expires_at,
        reason: reason.clone(),
    };
    if let Some(ack) = via_daemon(&config, op).await? {
        report_ack(&ack)?;
        println!(
            "     Applied by the running daemon: the firewall, nginx and Cloudflare lists follow."
        );
        return Ok(());
    }
    let engine = Engine::new(config);
    engine
        .cli_block_ip(BlockEntry {
            ip,
            reason,
            blocked_at: Utc::now(),
            expires_at,
            auto: false,
        })
        .await?;

    println!(
        "  {} Blocked {} for {}",
        colored::Colorize::green("OK"),
        ip,
        duration_str
    );

    info!(ip = %ip, duration = duration_str, "IP blocked via CLI");
    Ok(())
}

/// v4.2: with the daemon running, hand a block/unblock to it, so the kernel
/// set, the nginx blocklist and the Cloudflare list all follow. `None` when
/// the daemon is not running (the caller then edits the saved state, which
/// the daemon loads when it starts).
async fn via_daemon(
    config: &aegis::config::schema::AegisConfig,
    op: aegis::core::control::ControlOp,
) -> Result<Option<aegis::core::control::ControlAck>> {
    use aegis::core::control::{control_dir, submit, wait, WaitOutcome};
    if !is_daemon_running() {
        return Ok(None);
    }
    if !aegis::util::privileges::check_root() {
        anyhow::bail!("the Aegis daemon is running as root: run this with sudo");
    }
    let dir = control_dir(&resolve_path(&config.general.data_dir));
    let id = submit(&dir, op)?;
    let outcome =
        tokio::task::spawn_blocking(move || wait(&dir, &id, std::time::Duration::from_secs(10)))
            .await?;
    match outcome {
        WaitOutcome::Answered(a) => Ok(Some(a)),
        WaitOutcome::Taken => anyhow::bail!(
            "the daemon took the request but did not answer within 10s; see `journalctl -u aegis`"
        ),
        WaitOutcome::NotTaken => anyhow::bail!(
            "the running daemon did not pick up the request (still on an Aegis older than 4.2? \
             run `sudo systemctl restart aegis` and try again)"
        ),
    }
}

fn report_ack(ack: &aegis::core::control::ControlAck) -> Result<()> {
    if !ack.ok {
        anyhow::bail!("{}", ack.message);
    }
    let tag = if ack.changed {
        colored::Colorize::green("OK")
    } else {
        colored::Colorize::yellow("WARN")
    };
    println!("  {} {}", tag, ack.message);
    Ok(())
}

/// Unblock an IP address manually.
async fn cmd_unblock(config: aegis::config::schema::AegisConfig, ip_str: &str) -> Result<()> {
    let ip: IpAddr = ip_str
        .parse()
        .with_context(|| format!("Invalid IP address: '{}'", ip_str))?;

    if let Some(ack) = via_daemon(&config, aegis::core::control::ControlOp::Unblock { ip }).await? {
        report_ack(&ack)?;
        println!(
            "     Applied by the running daemon: the firewall, nginx and Cloudflare lists follow."
        );
        return Ok(());
    }
    let engine = Engine::new(config);
    let removed = engine.cli_unblock_ip(&ip).await?;

    if removed {
        println!("  {} Unblocked {}", colored::Colorize::green("OK"), ip);
        info!(ip = %ip, "IP unblocked via CLI");
    } else {
        println!(
            "  {} IP {} was not in the block list",
            colored::Colorize::yellow("WARN"),
            ip
        );
    }

    Ok(())
}

/// Create or update the file integrity baseline.
async fn cmd_baseline(config: aegis::config::schema::AegisConfig) -> Result<()> {
    output::print_banner();
    println!("\n  Creating file integrity baseline...\n");

    let watch_paths = &config.file_integrity.watch_paths;
    let exclude_paths = &config.file_integrity.exclude_paths;
    let baseline_path = resolve_path(&config.file_integrity.baseline_path);

    for wp in watch_paths {
        let path = std::path::Path::new(wp); // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
        if !path.exists() {
            eprintln!("  Skipping non-existent path: {}", wp);
        } else {
            println!("  Scanning: {}", wp);
        }
    }

    let (baseline, file_count, error_count) =
        aegis::init::build_baseline_map(watch_paths, exclude_paths)?;

    // Ensure parent directory exists.
    if let Some(parent) = baseline_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let json = serde_json::to_string_pretty(&baseline)?;
    std::fs::write(&baseline_path, &json)
        .with_context(|| format!("Failed to write baseline to {}", baseline_path.display()))?;

    println!(
        "\n  Baseline created: {} files hashed ({} errors)",
        file_count, error_count
    );
    println!("  Saved to: {}", baseline_path.display());

    Ok(())
}

/// Which config file a command used, for its output.
fn describe_config_path(p: Option<&std::path::Path>) -> String {
    match p {
        Some(p) => std::fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .display()
            .to_string(),
        None => "none found (built-in defaults)".to_string(),
    }
}

/// `aegis cloudflare check|sync`.
async fn cmd_cloudflare(
    config: aegis::config::schema::AegisConfig,
    config_path: Option<&std::path::Path>,
    action: CloudflareAction,
) -> Result<()> {
    use aegis::response::cloudflare as cf;
    println!("Config: {}", describe_config_path(config_path));
    let cfg = config.cloudflare.clone();
    if cfg.accounts.iter().all(|a| !a.enabled) {
        println!(
            "No [[cloudflare.accounts]] configured. See the [cloudflare] section of aegis.toml."
        );
        return Ok(());
    }
    if !cfg.enabled {
        println!("Note: [cloudflare] enabled = false, so the daemon does not sync yet.\n");
    }
    let transport = cf::HttpTransport::new()?;
    match action {
        CloudflareAction::Check => {
            let mut all_ok = true;
            for (account, lines) in cf::check(&cfg, &transport).await {
                println!("Account '{account}':");
                for (ok, text) in lines {
                    all_ok &= ok;
                    println!("  {} {text}", if ok { "OK  " } else { "FAIL" });
                }
            }
            if !all_ok {
                std::process::exit(1);
            }
        }
        CloudflareAction::Sync { dry_run } => {
            let data_dir = resolve_path(&config.general.data_dir);
            let storage = aegis::storage::Storage::new(&data_dir);
            let blocked = storage
                .load_block_list()
                .context("cannot read the block list (run with sudo)")?;
            let never = cf::never_push_nets(&config);
            let desired = cf::desired_items(&blocked, &never, cfg.max_items, Utc::now());
            println!(
                "{} active blocks, {} to push (whitelisted, safety-pinned and private IPs are never pushed; cap {}).",
                blocked.len(),
                desired.len(),
                cfg.max_items
            );
            if dry_run {
                return Ok(());
            }
            let mut sync = cf::EdgeSync::new(cfg, transport);
            let mut failed = false;
            for r in sync.pass(&desired, std::time::Instant::now()).await {
                match &r.error {
                    None => println!(
                        "Account '{}': +{} -{} -> {} IPs at the edge",
                        r.account, r.added, r.removed, r.total
                    ),
                    Some(e) => {
                        failed = true;
                        println!("Account '{}': FAILED: {e}", r.account)
                    }
                }
                for z in &r.zones {
                    println!("  {z}");
                }
            }
            if failed {
                std::process::exit(1);
            }
        }
    }
    Ok(())
}

/// Generate a security report.
async fn cmd_report(
    config: aegis::config::schema::AegisConfig,
    format: &str,
    output: Option<&str>,
) -> Result<()> {
    let data_dir = resolve_path(&config.general.data_dir);
    let storage = aegis::storage::Storage::new(&data_dir);

    let engine = Engine::new(config);
    let state = engine.state();
    {
        let mut state_guard = state.write().await;
        match storage.load_threats() {
            Ok(threats) if !threats.is_empty() => {
                state_guard.add_threats(threats);
            }
            _ => {}
        }
    }
    let state_guard = state.read().await;

    match format {
        "html" => {
            let html = aegis::cli::report::generate_html_report(&state_guard)?;
            if let Some(path) = output {
                std::fs::write(path, &html)?;
                println!("  HTML report written to {}", path);
            } else {
                println!("{}", html);
            }
        }
        "pdf" => {
            let path = output.unwrap_or("aegis-report.pdf");
            aegis::cli::report_pdf::generate_pdf_report(&state_guard, path)?;
            println!("  PDF report written to {}", path);
        }
        _ => {
            // text format (default)
            let report_text = report::generate_report(&state_guard)?;
            if let Some(path) = output {
                std::fs::write(path, &report_text)?;
                println!("  Text report written to {}", path);
            } else {
                println!("{}", report_text);
            }
        }
    }

    Ok(())
}

/// Validate the configuration file.
fn cmd_check(
    config: aegis::config::schema::AegisConfig,
    config_path: Option<&std::path::Path>,
) -> Result<()> {
    use colored::Colorize;

    println!("\n  Aegis Configuration Validator\n");
    println!("  Config: {}\n", describe_config_path(config_path));

    let result = validate::validate_config(&config);

    if result.errors.is_empty() && result.warnings.is_empty() {
        println!(
            "  {} Configuration is valid. No issues found.\n",
            "OK".green().bold()
        );
        print_nginx_audit(&config);
        return Ok(());
    }

    if !result.errors.is_empty() {
        println!("  {} ({}):", "ERRORS".red().bold(), result.errors.len());
        for err in &result.errors {
            println!("    {} {}", "✗".red(), err);
        }
        println!();
    }

    if !result.warnings.is_empty() {
        println!(
            "  {} ({}):",
            "WARNINGS".yellow().bold(),
            result.warnings.len()
        );
        for warn in &result.warnings {
            println!("    {} {}", "!".yellow(), warn);
        }
        println!();
    }

    if result.is_ok() {
        println!(
            "  {} Configuration is valid ({} warning(s)).\n",
            "OK".green().bold(),
            result.warnings.len()
        );
    } else {
        println!(
            "  {} Configuration has {} error(s). Please fix them before running Aegis.\n",
            "FAIL".red().bold(),
            result.errors.len()
        );
    }

    print_nginx_audit(&config);
    Ok(())
}

/// `aegis check` nginx section: the same audit the daemon runs. Printed
/// only when `[nginx_audit]` is enabled and the nginx config exists;
/// findings are warnings and do not change the exit status.
fn print_nginx_audit(config: &aegis::config::schema::AegisConfig) {
    use aegis::modules::nginx_audit;
    use colored::Colorize;

    let cfg = &config.nginx_audit;
    let path = std::path::Path::new(&cfg.config_path);
    if !cfg.enabled || !path.is_file() {
        return;
    }
    let settings = nginx_audit::AuditSettings::from_config(config);
    let report = nginx_audit::audit(path, &settings);

    println!("  {} ({}):", "NGINX".bold(), path.display());
    if report.issues.is_empty() {
        let mut checks = Vec::new();
        if report.real_ip_checked {
            checks.push("restore the real IP");
        }
        if report.blocklist_checked {
            checks.push("enforce the blocklist");
        }
        if report.logs_checked {
            checks.push("log where Aegis reads");
        }
        let what = match checks.len() {
            0 => String::new(),
            1 => format!(", all {}", checks[0]),
            n => format!(", all {} and {}", checks[..n - 1].join(", "), checks[n - 1]),
        };
        println!(
            "    {} {} sites checked{}",
            "OK:".green().bold(),
            report.servers_checked,
            what
        );
    } else {
        for issue in &report.issues {
            let who = if issue.server_names.is_empty() {
                "(all sites)".to_string()
            } else {
                issue.server_names.join(", ")
            };
            println!(
                "    {} [{}] {}",
                "!".yellow(),
                issue.kind.as_str(),
                who.bold()
            );
            println!("        {}", issue.message);
            println!("        {} {}", "fix:".cyan(), issue.fix);
            println!(
                "        {}",
                format!("at {}:{}", issue.file.display(), issue.line).dimmed()
            );
        }
        println!(
            "    {} issue(s) in {} site(s) checked",
            report.issues.len(),
            report.servers_checked
        );
    }
    const MAX_WARNINGS: usize = 5;
    for w in report.warnings.iter().take(MAX_WARNINGS) {
        println!("    {} {}", "note:".dimmed(), w.dimmed());
    }
    if report.warnings.len() > MAX_WARNINGS {
        println!(
            "    {}",
            format!(
                "note: {} more parse warning(s)",
                report.warnings.len() - MAX_WARNINGS
            )
            .dimmed()
        );
    }
    println!();
}

/// Manage the response whitelist.
async fn cmd_whitelist(
    config: aegis::config::schema::AegisConfig,
    action: WhitelistAction,
) -> Result<()> {
    use colored::Colorize;

    match action {
        WhitelistAction::List => {
            println!("\n  Whitelisted CIDR ranges:\n");
            if config.response.whitelist.is_empty() {
                println!("    (none)");
            } else {
                for (i, cidr) in config.response.whitelist.iter().enumerate() {
                    println!("    {}. {}", i + 1, cidr);
                }
            }
            println!();
        }
        WhitelistAction::Add { cidr } => {
            // Validate CIDR
            if cidr.parse::<ipnet::IpNet>().is_err() && cidr.parse::<std::net::IpAddr>().is_err() {
                anyhow::bail!("Invalid CIDR or IP address: '{}'", cidr);
            }

            if config.response.whitelist.contains(&cidr) {
                println!(
                    "  {} '{}' is already in the whitelist",
                    "WARN".yellow(),
                    cidr
                );
                return Ok(());
            }

            // Use toml_edit to preserve comments/formatting
            let config_path = aegis::config::defaults::find_system_config_path()
                .ok_or_else(|| anyhow::anyhow!("No config file found. Run 'aegis init' first."))?;
            let content = std::fs::read_to_string(&config_path)?;
            let mut doc = content
                .parse::<toml_edit::DocumentMut>()
                .context("Failed to parse config file for editing")?;

            // Ensure [response] and whitelist exist
            if !doc.contains_key("response") {
                doc["response"] = toml_edit::Item::Table(toml_edit::Table::new());
            }
            let response = doc["response"].as_table_mut().unwrap();
            if !response.contains_key("whitelist") {
                response["whitelist"] = toml_edit::value(toml_edit::Array::new());
            }
            let whitelist = response["whitelist"]
                .as_array_mut()
                .ok_or_else(|| anyhow::anyhow!("whitelist is not an array in config"))?;
            whitelist.push(cidr.as_str());

            std::fs::write(&config_path, doc.to_string())?;
            println!(
                "  {} Added '{}' to whitelist in {}",
                "OK".green(),
                cidr,
                config_path.display()
            );
        }
        WhitelistAction::Remove { cidr } => {
            let config_path = aegis::config::defaults::find_system_config_path()
                .ok_or_else(|| anyhow::anyhow!("No config file found. Run 'aegis init' first."))?;
            let content = std::fs::read_to_string(&config_path)?;
            let mut doc = content
                .parse::<toml_edit::DocumentMut>()
                .context("Failed to parse config file for editing")?;

            if let Some(response) = doc.get_mut("response").and_then(|r| r.as_table_mut()) {
                if let Some(whitelist) =
                    response.get_mut("whitelist").and_then(|w| w.as_array_mut())
                {
                    let before_len = whitelist.len();
                    whitelist.retain(|v| v.as_str() != Some(cidr.as_str()));
                    if whitelist.len() == before_len {
                        println!("  {} '{}' was not in the whitelist", "WARN".yellow(), cidr);
                        return Ok(());
                    }
                }
            }

            std::fs::write(&config_path, doc.to_string())?;
            println!(
                "  {} Removed '{}' from whitelist in {}",
                "OK".green(),
                cidr,
                config_path.display()
            );
        }
    }

    Ok(())
}

/// Enable or disable file integrity monitoring.
async fn cmd_fi(config: aegis::config::schema::AegisConfig, on: bool, off: bool) -> Result<()> {
    use colored::Colorize;

    if !on && !off {
        // Just show current status
        println!(
            "\n  File integrity is currently: {}\n",
            if config.file_integrity.enabled {
                "enabled".green().bold()
            } else {
                "disabled".yellow().bold()
            }
        );
        println!("  Usage: aegis fi --on | --off");
        return Ok(());
    }

    let enable = on;
    let config_path = aegis::config::defaults::find_system_config_path()
        .ok_or_else(|| anyhow::anyhow!("No config file found. Run 'aegis init' first."))?;
    let content = std::fs::read_to_string(&config_path)?;
    let mut doc = content
        .parse::<toml_edit::DocumentMut>()
        .context("Failed to parse config file for editing")?;

    if !doc.contains_key("file_integrity") {
        doc["file_integrity"] = toml_edit::Item::Table(toml_edit::Table::new());
    }
    doc["file_integrity"]["enabled"] = toml_edit::value(enable);
    std::fs::write(&config_path, doc.to_string())?;

    if enable {
        println!(
            "  {} File integrity enabled in {}",
            "OK".green(),
            config_path.display()
        );

        // Smart mode: the daemon builds its baseline on the first scan.
        let baseline_path = resolve_path(&config.file_integrity.baseline_path);
        if config.file_integrity.mode != "classic" {
            println!(
                "  Smart mode: after the restart, the daemon records the watched files and \
                 checks them against the package database (seconds, once). \
                 Run `sudo aegis integrity` any time for a full check."
            );
        } else if !baseline_path.exists() {
            println!("  Generating baseline (no existing baseline found)...\n");
            cmd_baseline(config.clone()).await?;
        }
    } else {
        println!(
            "  {} File integrity disabled in {}",
            "OK".green(),
            config_path.display()
        );
    }

    // Check if dashboard is running and try to notify it
    let token_path = &config.dashboard.token_file;
    let action = if enable { "on" } else { "off" };
    // nosemgrep: rust.actix.path-traversal.tainted-path.tainted-path
    if let Ok(token) = std::fs::read_to_string(token_path) {
        let url = format!(
            "http://{}:{}/api/file-integrity/toggle?action={}&token={}",
            config.dashboard.bind,
            config.dashboard.port,
            action,
            token.trim()
        );
        // Best-effort: if dashboard is running, notify it
        if let Ok(resp) = reqwest::Client::new().post(&url).send().await {
            if resp.status().is_success() {
                println!("  Dashboard notified of config change.");
            }
        }
    }

    // The daemon reads its config at start: nothing changes until then.
    println!("  Restart aegis for changes to take effect: sudo systemctl restart aegis");
    Ok(())
}

/// `aegis integrity`: audit the system as it is now (read-only).
async fn cmd_integrity(config: aegis::config::schema::AegisConfig) -> Result<()> {
    use aegis::core::threat::ThreatSeverity;
    use colored::Colorize;

    if !aegis::util::privileges::check_root() {
        println!(
            "  {} not root: /etc/shadow, /root and the cron spools are skipped (use sudo)",
            "NOTE".yellow()
        );
    }
    println!("\n  Checking system files against the package database...");
    let fi = config.file_integrity.clone();
    let started = std::time::Instant::now();
    let (mut findings, files) = tokio::task::spawn_blocking(move || {
        aegis::modules::file_integrity::smart_scanner(&fi).audit_now()
    })
    .await?;
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    println!(
        "  Checked {files} watched files in {:.1}s.\n",
        started.elapsed().as_secs_f32()
    );
    if findings.is_empty() {
        println!(
            "  {} every package file matches its package, no extra root account, \
             no system account with a password, no ld.so.preload.",
            "CLEAN".green().bold()
        );
    }
    for f in &findings {
        let label = match f.severity {
            ThreatSeverity::Critical => "CRITICAL".red().bold(),
            ThreatSeverity::High => "HIGH".red(),
            ThreatSeverity::Medium => "MEDIUM".yellow(),
            _ => "LOW".normal(),
        };
        println!("  {label:>8}  {}", f.message);
    }
    let baseline = aegis::modules::file_integrity::smart_baseline_path(&config.file_integrity);
    println!();
    if !config.file_integrity.enabled {
        println!(
            "  Continuous watching is off. Turn it on: sudo aegis fi --on && sudo systemctl restart aegis"
        );
    } else if let Ok(m) = std::fs::metadata(&baseline) {
        let when = m
            .modified()
            .ok()
            .map(|t| {
                chrono::DateTime::<chrono::Local>::from(t)
                    .format("%Y-%m-%d %H:%M")
                    .to_string()
            })
            .unwrap_or_default();
        println!("  The daemon watches these files continuously (baseline updated {when}).");
    }
    if findings.iter().any(|f| f.severity >= ThreatSeverity::High) {
        println!(
            "  Not you or apt? Verify a package with `dpkg -V <package>` and reinstall it from apt; \
             treat the machine as compromised until you know."
        );
    }
    Ok(())
}

/// Check for or perform a self-update.
async fn cmd_update(
    _config: aegis::config::schema::AegisConfig,
    check_only: bool,
    force: bool,
) -> Result<()> {
    aegis::update::run_update(check_only, force).await
}

/// Interactive SMTP mail configuration.
fn cmd_init_mail(config: aegis::config::schema::AegisConfig) -> Result<()> {
    aegis::init::mail::run_init_mail(&config)
}

/// Full system hardening init.
fn cmd_init(
    config: aegis::config::schema::AegisConfig,
    skip_sysctl: bool,
    skip_baseline: bool,
    skip_service: bool,
    skip_firewall_cleanup: bool,
    skip_fail2ban: bool,
    skip_dashboard: bool,
) -> Result<()> {
    let flags = aegis::init::InitFlags {
        skip_sysctl,
        skip_baseline,
        skip_service,
        skip_firewall_cleanup,
        skip_fail2ban,
        skip_dashboard,
    };
    aegis::init::run_init(&config, &flags)
}

/// Run CIS benchmark compliance audit.
async fn cmd_audit(
    config: aegis::config::schema::AegisConfig,
    profile: &str,
    format: &str,
    output: Option<&str>,
) -> Result<()> {
    use colored::Colorize;

    output::print_banner();
    println!(
        "\n  Running CIS benchmark audit (profile: {})...\n",
        profile
    );

    let audit_module = aegis::modules::audit::AuditModule::new(config.audit.clone());
    let results = audit_module.run_audit(profile).await?;

    let total = results.len();
    let passed = results.iter().filter(|r| r.pass).count();
    let failed = total - passed;
    let score = if total > 0 {
        (passed as f64 / total as f64) * 100.0
    } else {
        100.0
    };

    match format {
        "json" => {
            let json = serde_json::to_string_pretty(&results)?;
            if let Some(path) = output {
                std::fs::write(path, &json)?;
                println!("  JSON audit report written to {}", path);
            } else {
                println!("{}", json);
            }
        }
        _ => {
            println!(
                "  Compliance Score: {:.0}% ({}/{} checks passed)\n",
                score, passed, total
            );
            for result in &results {
                let status = if result.pass {
                    "PASS".green().to_string()
                } else {
                    "FAIL".red().to_string()
                };
                println!("  [{}] {} - {}", status, result.id, result.title);
                if !result.pass {
                    println!("         {}", result.details);
                    if !result.remediation.is_empty() {
                        println!("         Fix: {}", result.remediation);
                    }
                }
            }

            if failed > 0 {
                println!(
                    "\n  {} {} check(s) failed. Review remediations above.\n",
                    "WARN".yellow().bold(),
                    failed
                );
            } else {
                println!("\n  {} All checks passed.\n", "OK".green().bold());
            }
        }
    }

    Ok(())
}

/// Start the gRPC fleet aggregation server.
#[cfg(feature = "server")]
async fn cmd_server(
    _config: aegis::config::schema::AegisConfig,
    bind: &str,
    _tls_cert: Option<&str>,
    _tls_key: Option<&str>,
) -> Result<()> {
    use colored::Colorize;
    println!(
        "\n  {} gRPC server mode is not yet implemented.",
        "TODO".yellow().bold()
    );
    println!("  Would bind to: {}", bind);
    Ok(())
}

/// Upgrade aegis.toml to the current schema (see `config::upgrade`).
/// Uses an explicit `--config` path, else the system config path
/// (/etc/aegis/ or ~/.config/aegis/), never ./aegis.toml.
fn cmd_config_upgrade(explicit: Option<&std::path::PathBuf>, dry_run: bool) -> Result<()> {
    let path = match explicit {
        Some(p) if p.exists() => p.clone(),
        Some(p) => anyhow::bail!("Config file not found: {}", p.display()),
        None => match aegis::config::defaults::find_system_config_path() {
            Some(p) => p,
            None => {
                println!("  No config file found. Run 'aegis init' for initial setup.");
                return Ok(());
            }
        },
    };
    let report = aegis::config::upgrade::upgrade_file(&path, dry_run)?;
    let o = &report.outcome;
    println!(
        "  Config upgrade: {} (config_version {} -> {}){}",
        path.display(),
        o.from_version,
        o.to_version,
        if dry_run { " [dry run]" } else { "" }
    );
    for change in &o.changes {
        println!("    {change}");
    }
    for e in &report.validation_errors {
        println!("    WARN validation: {e}");
    }
    if let Some(b) = &report.backup {
        println!("  Backup: {}", b.display());
    }
    if dry_run && o.changed() {
        println!("  Dry run: nothing written.");
    }
    println!("  {}", report.summary());
    Ok(())
}
