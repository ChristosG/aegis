# Changelog

## [4.3.7] - 2026-12-24

### Security
- 4.3.6 could crash the network scan: the beacon session-cap check sliced each interpreter argument at a
  byte offset, so an argument starting with a non-ASCII character (a Greek or accented file name,
  `python3 x.py Αθήνα`) panicked while a lock was held. The scan task ended and network monitoring
  stopped until the next daemon restart, with only a log line. Fixed, and covered by an exhaustive test
  over short strings of dashes, slashes and multi-byte characters.
- Periodic module scans now run supervised: a panic in any module is logged and the next scan runs as
  usual, instead of the module going dark. The network module's locks recover from poisoning.
- Session-cap argument analysis, from the same review: path resolution stops at `/proc` and `/dev/fd`
  (`/dev/stdin` -> `/proc/self/...` would have been read as the daemon's own); `@/tmp/x` and `+/tmp/x`
  are recognised; `bash -s`, `deno eval`/`bun eval`, `repl` and `data:` URLs count as inline code.
- The session cap's argument analysis is a heuristic, not a sandbox: a program already running as you
  in your desktop session can still find spellings it does not parse (shell options taking values,
  `deno run` sub-arguments). The cap only lowers such a beacon to Medium; it is still detected, logged
  and shown on the dashboard. Turn the cap off with `c2_beacon_protect_user_sessions = false`.

 - 2026-12-24

### Changed
- C2 beacon severity now follows the evidence. Every beacon was Critical, so 4 regularly spaced
  connections from an API client (`claude -p` agents and their MCP servers, `gh`, node, the Semgrep plugin)
  raised a Critical popup: every beacon alert in two months of real logs was one of these, all at the
  4-sample minimum. Now a short burst is Medium (dashboard, no popup), 8 samples over 10 min is High and
  12 samples over 30 min is Critical.
- Beacon window 5 min → 1 hour (`c2_beacon_window`, migrated by `config-upgrade` while it still has the
  old default; schema 5 → 6), and 40 samples are kept per connection (was 20). With 5 minutes and 4
  samples needed, nothing slower than one connection every 75 s could be detected, which missed most
  real implants (1–15 min check-ins) while catching chatty developer tools.
- New `[network] c2_beacon_protect_user_sessions` (default on): beacons from programs running in your own
  local terminal or desktop session are capped at Medium and routed to alert (never block, GeoIP
  included). The process must carry the audit session of your local desktop (cron jobs and SSH logins get
  their own, which a program cannot change), descend from an exe-verified terminal or desktop shell that
  is not tmux/screen, and not run from or point its arguments/working directory into /tmp, /var/tmp or
  /dev/shm (paths resolved through the process's own view of the filesystem, symlinks and `..`
  included; Aegis's own /tmp is private). Interpreters running inline code (`-c`, `-e`, `--eval`, ...) or
  without a visible script (stdin, a REPL, a process title rewritten over its arguments), arguments
  pointing into /proc or /dev/fd, and argument lists too long to examine are never capped. Root, deleted executables and anything detached from the session (cron, systemd units,
  autostart, daemonized backdoors) are never capped. The cap is off while you have an SSH session (even
  one that is closing with processes left behind), since that login could start programs inside the
  desktop. Every socket of a connection must qualify, and one sample from outside a session lifts the
  cap until it leaves the window. Session origin and series start are saved in `beacon_tracks.json`, so
  a restart keeps them; a series restarts after a pause longer than `c2_beacon_max_interval_secs`.
  Known limit: a program already running as you (cron, a user timer) can ask the desktop to open a
  terminal running a payload; that payload is capped (a terminal window appears, and the event is still
  recorded as Medium).

### Security
- `protect_user_sessions` (4.3.4) checked for an SSH origin by opening `/run/systemd/sessions/<audit
  session id>`. logind does not always number sessions by audit id (on a GNOME desktop they differ), so
  the check never matched and a payload started over SSH through a detached tmux could keep its
  protection. Remote sessions are now matched through the process's `session-<id>.scope` cgroup (which
  it cannot leave, and which outlives the session leader) and through the audit session of each
  session's leader.
- The engine's duplicate filter keyed C2 beacons on type, IP and port only, so a beacon's escalation to
  High or Critical within the hour was dropped, and a capped beacon from one program could hide another
  program's beacon to the same endpoint. The key now includes the program and the severity.

### Fixed
- A beacon was logged as a warning and re-sent every scan (every 15 s) while it lasted: 341 log lines for
  13 alerts in one night. It is now reported once, and again only if its severity rises.
- nginx audit: a new issue is reported only if it is still there 2 minutes after it appeared. `certbot
  renew` adds a temporary server block for its HTTP challenge, which raised "sites Aegis cannot fully
  protect" followed a minute later by "all previously reported issues are resolved". Transient issues
  now produce neither, and a "resolved" that falls while a new issue is pending is sent once that one
  settles instead of being lost.

## [4.3.5] - 2026-12-22

### Fixed
- New default entries in a list now reach existing installs. `config-upgrade` (run by the package on
  every upgrade) added only missing options and treated a list you already had as yours, so a new entry
  such as 4.3.4's cargo pattern reached fresh installs only. A release can now add entries to an
  existing list, once, on the schema bump that introduced them: anything you delete afterwards stays
  deleted, nothing is removed or reordered, and the change is listed with a backup as before. Config
  schema 4 → 5 adds `^/tmp/.+/target/(debug|release)/` to `[process] benign_exec_patterns`.

## [4.3.4] - 2026-12-22

### Security
- maxminddb 0.27 → 0.34 (RUSTSEC-2026-0712: excessive data expansion when decoding a crafted GeoIP
  database). GeoIP is off by default, and the database is a local root-owned file.

### Fixed
- Process kills are pinned to the exact process that was flagged. A kill used the bare pid, and waited
  2 s before SIGKILL; if the process had exited and the kernel reused its pid, an unrelated process could
  be signalled. Each process event now records the process start time, and nothing is signalled unless
  the pid still has it. Pids 0, 1 and negative values (`kill(-1)` means every process) are refused.
  Only "no such process" counts as exited: a process that makes its stat line unreadable (for example a
  non-UTF-8 name set with prctl) is still signalled. /proc reads of comm, stat, status and cmdline
  are byte-safe.
- Short-lived build and test binaries (`go test`, cargo build scripts) that exited before Aegis
  finished judging them lost their session protection and were judged at High/kill, because their
  ancestry was read from /proc after they had gone. The parent now comes from the scan's own process
  list, so they get the same protection (or build-artefact recognition) as long-running ones.
- Go installed from the official tarball anywhere under the home directory (for example
  `~/.local/go-install/go/bin/go`) is recognised as a build tool.
- New default build-artefact pattern `^/tmp/.+/target/(debug|release)/` for cargo target dirs under
  /tmp. It still requires ownership and a verified cargo ancestor.

## [4.3.3] - 2026-12-21

### Security
- File integrity: scans pause while dpkg runs. Until now that check looked only at the process name, so
  any local user could start a program called `dpkg` and pause the scans for as long as it ran. A process
  now counts as dpkg only if root owns it and it executes `/usr/bin/dpkg`. Scans also wait at most
  10 minutes; past that they run anyway, softened as a package run.

## [4.3.2] - 2026-12-21

### Security
- File integrity, snapd unit recognition is tightened further:
  - `Exec*` lines must be exactly `/usr/bin/snap run [--timer=...|--command=stop|reload|post-stop]
    <snap>.<app>`, for the unit's own app, with no systemd `-@+!:` prefixes;
  - mount options must come from snapd's read-only set (no `rw`, `dev`, `suid`, `exec`);
  - a key that systemd would let a later line override (`Options`, `What`, `Type`, ...) may appear only
    once.

## [4.3.1] - 2026-12-21

### Security
- File integrity: snapd units are recognised by strict content only:
  - only the keys snapd writes (anything like `RootDirectory`, `Bind*`, `Environment`, `ExecStartPre` is
    rejected);
  - no line continuations and no `..`;
  - every `Exec*` line must be exactly `/usr/bin/snap run ...`, with no `;`;
  - an image mount must be read-only and `nodev` squashfs, with `What`/`Where` that agree
    (`/var/lib/snapd/snaps/<name>_<rev>.snap` at `/snap/<name>/<rev>`);
  - the revision must also appear in `snap list --all`. An unknown revision is reported at Low;
  - files over 64 KiB are not snapd's.

  A self-declared mount-control bind is reported at Low. Deletions are silenced only for snap-named mounts
  and links. 4.3.0 accepted `/usr/lib/snapd/../` paths, trusted `X-SnapdOrigin`, and checked lines one at
  a time.

## [4.3.0] - 2026-12-21

### Added
- **Smart file integrity** (`[file_integrity] mode = "smart"`, the new default; on for fresh installs).
  Each minute it checks the metadata of ~5k paths (about 20 ms): sudoers, SSH config and keys, cron,
  systemd units, `ld.so.preload`, PAM, login scripts, accounts, and the system binaries. Only changed files
  are hashed.
  - Changed content is judged against dpkg's records (md5sums, conffiles, diversions, merged `/usr`).
    A package update is silent. A file that differs from its package is a Critical
    `package_file_tampered`. A match while dpkg never ran (a possibly forged database) is High.
  - Account files are diffed by meaning: new uid-0 accounts, empty passwords, system accounts gaining a
    password or login shell, users added to privileged groups (`sudo`, `docker`, ...).
  - Other findings: setuid/world-writable/ownership changes, new SSH keys (comment and fingerprint, never
    the key), PATH hijacks in `/usr/local/bin`.
  - Scans wait while dpkg runs. Changes during a package run are lowered to Low. snapd units are ignored.
  - The first run audits what is already there.
  - New threat types `package_file_tampered` and `persistence_change`, alert only. High and Critical ones
    pop up on the desktop.
- `aegis integrity`: the full check on demand, read-only.
- `aegis notify-test` reports why a notification did not arrive (the tool's error, not a guess). The daemon
  warns at start when it cannot reach desktop sessions.

### Changed
- `aegis.service`: `AmbientCapabilities` adds `CAP_SETUID CAP_SETGID`. systemd 255 drops `CAP_SETUID` from
  a sandboxed root service unless it is ambient, which silently broke desktop notifications (`setpriv`
  could not switch to the user). If you keep your own copy in `/etc/systemd/system/aegis.service`, add the
  two capabilities there.
- `aegis fi --on` no longer builds a classic baseline in smart mode, and always tells you to restart.
- `aegis init` phase 4 leaves the smart baseline to the daemon.
- Upgrading adds the `mode`, `verify_packages` and `extra_paths` keys. An existing `enabled = false` is
  kept: turn it on with `sudo aegis fi --on && sudo systemctl restart aegis`. If you had classic file
  integrity enabled, you now get smart mode; set `mode = "classic"` to keep the old behaviour.

## [4.2.0] - 2026-12-20

### Added
- **Health alerts: "your Cloudflare token is not working".** A new `integration_failure` event (alert only,
  never blocks). The Cloudflare sync raises it on the 2nd failing pass when the token is expired, revoked or
  missing a permission, or after 30 minutes of network/API failures. It repeats daily until fixed, and a
  "resolved" notice follows the first good sync. Tokens with an expiry date are read every 6 hours
  (`tokens/verify`), with a warning from 7 days before expiry.
- **Dashboard health banner:** a red banner on every page while an integration is failing, with the fix.
  `/api/status` now reports `health`.
- **`aegis block` / `aegis unblock` go through the running daemon**, so the kernel set, the nginx blocklist
  and the Cloudflare list all change, and the daemon's next save cannot undo the edit. The CLI hands the
  request to the daemon through a root-only mailbox in the data dir and prints the daemon's answer. It works
  in both packages and falls back to the old direct path when the daemon is stopped. A manual unblock also
  resets the IP's reputation score.
- `aegis notify-test`: asks the running daemon to send a test desktop notification.
- **`sudo aegis setup cloudflare`**: guided edge-blocking setup, so other users don't need a script. It
  explains the token permissions, reads the token without echo into a 0600 root file, adds or updates the
  `[[cloudflare.accounts]]` entry (comments kept, backup made), runs the read-only check, pushes the list
  once and restarts Aegis. Any failure restores the config. Re-running with the same answers changes
  nothing. Supports `--dry-run` and non-interactive flags (`--account-id`, `--name`, `--zones`,
  `--token-file`).
- **`sudo aegis setup nginx-blocklist`**: enables `[response.nginx_blocklist]` and writes the initial map.
  It adds the `http {}` include through `conf.d/`, and adds `if ($aegis_blocked) { return 444; }` to the
  shared real-IP snippet used by your sites (only one that is included inside `server {}`). Sites not
  covered are listed with the exact line to add, and vhost files are never edited. Runs `nginx -t`,
  restoring every file byte for byte on failure, then reloads. Supports `--dry-run`.

### Fixed
- **Desktop notifications never appeared from the daemon.** As root, `notify-send` has no session bus. Aegis
  now delivers to logged-in administrators' sessions (`/run/user/<uid>/bus`; members of sudo, admin or
  wheel, or the users in the new `desktop_notify_users`), switching to the session owner with `setpriv`.
  Other users of a shared machine never see alerts.
- The daemon no longer exits when every module has stopped sending events. It keeps expiring blocks, syncing
  nginx and Cloudflare, and answering the CLI.

### Changed
- Desktop notifications: kills and health problems (failing integration, nginx site Aegis cannot protect)
  always notify, as does their "resolved" notice. Blocks notify only with the new
  `[response] desktop_notify_blocks = true` (off by default: a public server blocks about 100 IPs a day,
  all already handled).

## [4.1.1] - 2026-12-20

### Fixed
- **The CLI preferred `./aegis.toml` over `/etc/aegis/aegis.toml`.** When run from a source checkout (which ships an
  example `aegis.toml`), `sudo aegis ...` silently used the example config. As a result `aegis cloudflare check`
  and `sync` reported "no accounts" and exited 0. The search order is now `/etc/aegis/aegis.toml`,
  `~/.config/aegis/aegis.toml`, then `./aegis.toml`. The daemon was never affected, because systemd starts it
  in `/`.
- A `-c` path that does not exist is now an error, instead of a silent fallback to another file.
- `aegis cloudflare` exits non-zero when the config has no `[[cloudflare.accounts]]`. Both `aegis cloudflare`
  and `aegis check` print the config file they used.

## [4.1.0] - 2026-12-20

### Added
- **Cloudflare edge blocking** (`[cloudflare]`, opt-in). Aegis keeps one IP List per Cloudflare account
  equal to its active block list, and one WAF custom rule (`ip.src in $aegis_blocklist`) per zone, so
  blocked attackers are stopped at Cloudflare's edge before they reach the host. Sites behind a Cloudflare
  proxy or Tunnel get a third enforcement layer on top of the kernel firewall and the nginx blocklist.
  - Several accounts, each in its own `[[cloudflare.accounts]]` block with its own `token_file`. Aegis never
    uses or changes the tokens of other tools, and a failing account is logged and skipped while the others
    keep syncing.
  - Only changes are sent: new IPs are appended and removed ones deleted by item id. A check with no change
    makes no API call, and the list is fully re-read every 6 hours.
  - Never pushed: whitelisted IPs, `inbound_never_block` (Cloudflare's own edge), private/loopback addresses and
    expired blocks. Permanent and newest blocks come first, capped at `max_items` (default 9000; the Free
    plan allows 10,000 items).
  - The zone rule is created, or appended next to existing rules. A rule paused in the dashboard stays paused.
  - `aegis cloudflare check` is a read-only health check that names any missing token permission.
    `aegis cloudflare sync [--dry-run]` pushes the list now.
- **nginx config audit** (`[nginx_audit]`). It is on by default when `/etc/nginx/nginx.conf` exists. It flags
  sites that Aegis cannot see or protect:
  - vhosts that don't restore the real visitor IP (while the other sites do);
  - vhosts that skip the Aegis blocklist;
  - vhosts that log to a file Aegis doesn't read, or in a format it can't parse.

  It runs inside the daemon at startup, hourly, and within about a minute of any nginx config change. It
  alerts when new issues appear, reminds every 24h, and sends one "resolved" event. It never blocks. The
  results are also shown by `aegis check`.

### Fixed
- The fail2ban jail installed by `aegis init` now gets an `ignoreip` built from `[response] whitelist` and
  `inbound_never_block` (not the outbound safety pin, whose cloud ranges host attackers). Before, it banned every IP in the threat log for 24h, including whitelisted ones. Jails installed
  by older versions are left untouched: remove them as the README explains, since Aegis does its own blocking.
- `apt purge` now removes `aegis-threat.conf` (the jail and filter `aegis init` actually installs), not only
  the old `aegis.conf` name.
- The `[reputation]` comment in `aegis.toml` described escalating 1h/24h/7d blocks. Strikes really give a 24h
  block each time, and the 3rd within 30 days is permanent.

### Changed
- README rewritten for 4.x. It now covers the layered model, a Cloudflare and reverse-proxy guide, the full CLI,
  limits and footprint.
- The web module exposes its access-log line check (`is_parseable_access_line`) for the audit. Its parsing
  is unchanged.

## [4.0.2] - 2026-12-20

### Fixed
- **Upgrading from <= 4.0.0 still left the service stopped.** 4.0.1 detected the old `prerm`'s stop from
  systemd's `InactiveEnterTimestamp`, but that `prerm` also runs `systemctl disable`, which reloads systemd
  and unloads the stopped unit, wiping its timestamps. `preinst` now reads the evidence that survives:
  systemd's "unit stopped" journal entry (`MESSAGE_ID=9d1aaa27d60140bd96365438aad20286`) within the last
  5 minutes, falling back to the daemon's own shutdown save of `/root/.aegis/block_list.json`. Verified on a
  real systemd/journald; the package rehearsal now models the unload and reproduces the 4.0.1 failure.
  Upgrades from 4.0.1 on were never affected (their `prerm` leaves the service alone).

## [4.0.1] - 2026-12-20

### Fixed
- **`apt upgrade` left Aegis stopped and disabled.** The package `prerm` ran `systemctl disable` on every
  upgrade (not only on removal), so `postinst` saw "not enabled" and never restarted it. `prerm` now only
  stops/disables on `remove`; a new `preinst` records the service state and `postinst` restores it. The
  one-time upgrade *from* 4.0.0 (whose old `prerm` still runs first) is detected from systemd's
  stop timestamp and the service is re-enabled and restarted.
- **No more "keep your version or install the maintainer's version?" prompt for `aegis.toml`.** The default
  config now ships as `/usr/share/aegis/aegis.toml.default` (not a dpkg conffile) and is copied to
  `/etc/aegis/aegis.toml` only when missing. An existing config is always kept, and `aegis config-upgrade`
  adds new options to it; `postinst` lists every change and the backup path. (dpkg may print a harmless
  one-time "unable to delete old directory '/etc/aegis'" warning on this upgrade.)
- Time-dependent auth test (`test_window_persists_across_scans`) used a fixed date; timestamps are now
  relative to the current time.

### Changed
- **Zero-tolerance default is now `["reverse_shell"]` only.** `path_traversal` and `sqli_attempt` were
  permanent bans on the first hit, but a malicious page can make a visitor's browser send such a URL to
  your site (`<img src="https://your.site/?f=../../etc/passwd">`), banning an innocent visitor forever.
  They now get an instant 24h block; repeat offenders still reach a permanent ban via the strike counter
  (3 blocks within 30 days). Opt back in with `zero_tolerance_threats = ["path_traversal", "sqli_attempt", "reverse_shell"]`.

## [4.0.0] - 2026-12-20 — "Hyper Defense"

Built from an audit of 67 days of the production journal (2.8M lines) plus
a week of nginx logs and 70 days of sshd records. Design: `docs/specs/2026-12-20-hyper-defense.md`.

### Added
- **nftset kernel firewall** (`firewall_backend = "auto"` picks it when nft works): one `inet aegis_hd`
  table with timeout sets (kernel-managed expiry, no orphan rules), a `prerouting` guard that also covers
  Docker-published ports, preemptive drop of high-weight threat-feed CIDRs, and kernel port-scan detection.
  Legacy `AEGIS_BLOCK` iptables rules migrate automatically. Validated on a real kernel in an isolated netns.
- **SSH via journald**: sshd logs only to the journal on modern Ubuntu, so v3 never saw SSH attacks.
  Anchored, injection-proof parsing; `_UID=0` provenance; low-and-slow brute-force window (24h);
  per-attempt `ssh_invalid_user` / `ssh_failed_auth` signals; successful logins mark an IP trusted for 30 days.
- **Reputation engine** (`[reputation]`): weighted, decaying per-IP score across web, SSH, network and
  threat-feed signals. Blocks at 100 via a `reputation_block` that goes through every normal safety check.
  Calibrated on a week of real traffic: 85 scanners blocked, 0 of 41 legit clients.
- **Web hardening**: URL normalization (multi-round percent-decoding), `sensitive_file_probe`
  (`.env`, `.git/config`, keys, cloud-metadata SSRF), 404-burst / 444 signals, scanner User-Agent signal,
  optional `$host` vhost field, status-aware probe matching (real apps under `/console` are not probes).
- **nginx geo blocklist** (`[response.nginx_blocklist]`, opt-in): mirrors blocks to an nginx `geo` map so
  attackers reaching CDN-proxied sites (Cloudflare + realip) are refused with 444.
- **Verified crawlers**: Googlebot/Bingbot/etc. are exempt only after forward-confirmed reverse DNS;
  Google Cloud customer VMs are no longer exempt.
- **AbuseIPDB reporting** (`[abuseipdb]`, **off by default**) with a dashboard toggle on the new `/defense`
  page (live kernel set sizes, reputation leaderboard, strike stats).
- **Owner protection**: build-tool and interactive-session protection (exe-verified, comm-bound, not
  for remote logind sessions) so `go test` binaries, vllm and editor shells are not killed.
- `aegis config-upgrade` migrations, per-module scan intervals.

### Changed
- Direction-aware safety pin: `well_known_destinations` now only protects outbound threat types;
  inbound scanners from cloud ranges are blockable. Cloudflare edges are never auto-blocked inbound.
- Default overrides: `scanner_probe`, `port_scan` (SYN-only), `c2_beacon`, `syn_flood` → `alert`
  (blocking now flows through reputation or verified evidence). `hidden_process` → `alert`.
- New-outbound-destination noise (34K events / 67 days) demoted to info and filterable per trusted process.
- Plain IPs in `whitelist` now work (previously only CIDRs matched).

### Security
- Spoofable evidence (SYN-only scans, SYN-flood sources, half-open connections) never leads to a block.
- Addresses the kernel always passes (CGNAT, link-local, ULA, host networks) are refused rather than
  "blocked" as a no-op.
- Dashboard: same-origin + loopback-Host guards (DNS rebinding) on config writes, secret redaction
  registry, 0600 atomic config writes, fixed allowlist for the nginx reload command.
- Test builds never send desktop notifications or run firewall commands; fixtures use RFC 5737 IPs.

## [2.6.2] - 2026-05-09

### Fixed
- reverse-shell detector no longer false-positives on benign `import socket` Python scripts; signatures now require socket-creation AND exec/redirect proximity (#incident-20260509004453373-1434)

### Added
- `[process] dev_parent_allowlist` — downgrades severity to Medium and action to Alert when the parent process is a known interactive dev tool (claude, code, cursor, vim/nvim, jupyter, jetbrains IDEs, etc.). Threat is still recorded; only the auto-action is softened. Demoted events carry `degraded_by_dev_parent: true`.
- `[process] strict_under_dev_tools` — opt back into full severity for dev-tool parents (default false).
- `[response] desktop_notifications` — `notify-send` / libnotify on kill/block (default true). Best-effort; failure to deliver never crashes the response engine. Disable in headless deployments.
