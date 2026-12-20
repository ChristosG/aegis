# Aegis v4 "Hyper Defense": design spec (2026-12-20)

This spec is based on 67 days of production journal data (Oct 14 → Dec 20 2026) from the maintainer's own deployment: ~20 nginx vhosts on a desktop behind NAT, sshd on 2222 reached through Cloudflare Zero Trust, and Docker-published ports. It is the contract for every work package (WP) below.

## 0. Evidence: what production showed

| # | Finding | Evidence |
|---|---------|----------|
| F1 | SSH brute force is invisible. sshd logs only to journald (Ubuntu 24.04), but the auth module reads `/var/log/auth.log`. | 0 brute-force detections in 67 days; journald shows root password attempts from `164.30.17.82` and others |
| F2 | The safety pin (`well_known_destinations`) exempts all GCP customer ranges (34.64/10, 34.128/10, 35.x) for INBOUND threats. | Top unblocked web scanners are GCP VMs (600 req/week each); only 61/135 IPs with ≥5 404s per week were ever blocked |
| F3 | Expired blocks are removed from state but never from iptables. | Orphan rules grew to 6,161 before a reboot cleared them |
| F4 | Blocks live only in INPUT, so Docker-published ports (FORWARD path) stay reachable. IPv6 cannot be blocked with the iptables backend. | `0.0.0.0:5432` (Postgres) and others are Docker-published |
| F5 | The process module disrupts the maintainer's own work. | ~114 kills of `go test` binaries in `/tmp/go-build*/`; `--pool` miner pattern matched vllm `--pooler-config` / `--runner pooling` and a Claude Code shell snapshot |
| F6 | Noise | 34K "New Outbound Destination" alerts from chrome/firefox/code/Viber |
| F7 | Scanner-probe false positives | `/.well-known/security.txt` (RFC 9116) and `/.well-known/acme-challenge` (Let's Encrypt!) are treated as probes and blocked on the first hit |
| F8 | 60 s polling means up to 60 s of free attack time per attacker | engine.rs fallback loop |
| F9 | An old config file defeats new defaults. A present `[response.overrides]` table replaces the default map, and `config-upgrade` merges only one level deep. | Live config still has `c2_beacon = "block"` |
| F10 | Threat-intel feeds are only matched against live `/proc/net/tcp` sockets, never against web/auth log IPs. Feeds are re-parsed on every scan. | journal |

Ground truth: path-traversal detections were real attacks (`/@fs/etc/passwd` Vite exploit, `?file=../../.env`, AWS credential theft, `169.254.169.254` SSRF via `/_next/image`). Keep them sharp.

## 1. Principles

1. **Never hurt the owner.** No kill of interactive-user work and no block of the owner's own IPs. Outbound connectivity must never break.
2. **Direction matters.** The safety pin exists to protect *outbound destinations* (CDNs, GitHub). For *inbound attackers*, the only exemptions are the user whitelist, a narrow `inbound_never_block` list (CDN edges that proxy the user's own sites, e.g. Cloudflare), and search-engine crawlers that pass reverse+forward DNS verification. Google *Search* stays welcome; Google *Cloud customers* scanning `/.env` do not.
3. **Kernel is the source of truth.** Use nftables sets with per-element timeouts. Expiry, IPv4+IPv6, O(1) lookup, and Docker coverage (prerouting hook) all come with it.
4. **Score, don't flinch.** Low-confidence signals (a single probe path, a 444, a feed hit) accumulate per IP in a decaying reputation score, and the block happens when the score crosses a threshold. High-confidence signals (traversal, SQLi, sensitive-file grabs) still block immediately.
5. **Opt-in for anything that talks to third parties** (AbuseIPDB, Cloudflare API).
6. **Backward compatible.** Old configs keep loading, and `aegis config-upgrade` (run by the .deb postinst) migrates known-bad legacy values with a backup.

## 2. Work packages

### WP-A: Kernel firewall (`src/response/`)
- New backend `nftset` in `src/response/nftset.rs`: table `inet aegis_hd`.
  - Sets:
    - `block4`/`block6`: `ipv4_addr`/`ipv6_addr`, `flags timeout`. Permanent bans have no timeout.
    - `allow4`/`allow6`: `flags interval`, filled from the whitelist plus `inbound_never_block`.
    - `feed4`/`feed6`: `flags interval`, preemptive threat-feed blocking.
    - `probe4`/`probe6`: dynamic, `flags dynamic,timeout`, `timeout 60s`, element type `ipv4_addr . inet_service`, used for port-scan detection.
  - Chain `guard`: `type filter hook prerouting priority -150` (after conntrack at -200, before DNAT at -100, so Docker-forwarded traffic is covered):
    ```
    iif "lo" return
    ip saddr @allow4 return ; ip6 saddr @allow6 return
    ip saddr @block4 drop ; ip6 saddr @block6 drop
    ct state new ip saddr @feed4 drop ; ct state new ip6 saddr @feed6 drop   (only if preemptive enabled)
    ct state new tcp flags & (syn|ack) == syn fib daddr type local add @probe4 { ip saddr . tcp dport } (and v6)   (only if port-scan detect enabled)
    ```
  - Load the whole table atomically with `nft -f -` (a generated ruleset string, unit-testable).
  - `block_ip(ip, Option<Duration>)` adds an element with `timeout Ns`. Unblock deletes the element. `list_blocked_ips` uses `nft -j list set`.
- `firewall_backend = "auto"` becomes the default: nftset if `nft list tables` succeeds, else iptables.
- **Legacy migration:** when nftset starts and an iptables `AEGIS_BLOCK` chain exists, move every still-active state entry into the set, then flush and delete the legacy chain and its INPUT jump. Log the counts.
- **Expiry fix (all backends):** housekeeping must call `unblock_ip_firewall` for every expired IP, not just drop it from state.
- **iptables backend:** add `ip6tables` for v6 and a `DOCKER-USER` jump when that chain exists.
- **Direction-aware safety pin:** `block_ip` receives the threat type key. For inbound threat types, check the whitelist, then `inbound_never_block`, then a verified crawler (async rDNS PTR, then forward A/AAAA confirm, cached 24 h, domains in `verified_crawler_domains`). For outbound types (`c2_beacon`, `suspicious_connection`, `new_outbound_destination`, `dns_*`, `data_exfiltration`, outbound `threat_intel_match`), keep `well_known_destinations`.
- **Preemptive feed blocking:** after each feed refresh, load CIDRs from feeds with `weight >= preemptive_min_weight` (default 90: firehol_level1 and spamhaus_drop) into `feed4`/`feed6`. Before loading, subtract: whitelist, `inbound_never_block`, host interface networks, 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16, 172.16/12, 192.168/16, 224/4, 240/4, fc00::/7, fe80::/10. These are bogons that firehol lists but that would hurt LAN, Docker, or Tailscale. The rule matches only `ct state new` inbound, so outbound connections are never affected.
- **Port scan:** a reader (every 15 s) counts distinct dports per saddr in `probe4`/`probe6` and emits `port_scan` when the count is ≥ `port_scan_distinct_ports` (default 15).

### WP-B: SSH and auth (`src/modules/auth/`)
- A journald source streams `journalctl -f -o json --since now _COMM=sshd + _COMM=sshd-session` through a long-lived child (tokio process), so detection is real-time. Fall back to the file sources. Default `auth.journald = "auto"` (use it when `journalctl` exists).
- Patterns: Failed password/publickey/keyboard-interactive/none; Invalid user; "Connection closed by (invalid|authenticating) user X IP port N [preauth]"; "Disconnected from (invalid|authenticating) user"; "maximum authentication attempts exceeded"; "Unable to negotiate"; "banner exchange: Connection from IP port N: invalid format"; "kex_exchange_identification"; "Did not receive identification string from IP". Do not double-count Invalid user + Failed password for the same attempt.
- Sliding window per IP that persists across scans (VecDeque of timestamps, pruned to the window), emitting `brute_force` once per window crossing.
- **Successful-login trust:** an `Accepted ...` from a public IP records that IP as trusted for `trust_successful_logins_days` (default 30) in `data_dir/trusted_ips.json`. Trusted IPs are never auto-blocked (event downgraded to Alert). Logins from loopback (cloudflared) are ignored for trust.

### WP-C: Web and reputation (`src/modules/web/`, new `src/core/reputation.rs`)
- Normalization: iterative percent-decoding (max 3 rounds), `+` → space in the query, `\` → `/`, collapse `//`, lowercase for matching. Fixes the `%2e%2e%2f`, `..%2f`, `%252e`, `%5c` bypasses.
- Benign paths are never probes: `/.well-known/acme-challenge/`, `/.well-known/security.txt`, `/.well-known/` in general, `/robots.txt`, `/sitemap.xml`, `/favicon.ico`, `/ads.txt`, `/humans.txt`, `/apple-app-site-association`.
- New high-confidence `sensitive_file_probe` (zero-tolerance): `/.env` (any dir), `/.git/config`, `/.git/HEAD`, `.aws/credentials`, `/@fs/`, `/wp-config.php.bak`-style backups, `/.ssh/`, `id_rsa`, `/etc/passwd`, `/proc/self/environ`, `169.254.169.254`, `metadata.google.internal`.
- Scanner UA: match `httpx` only as a product token (`^httpx` or `projectdiscovery`), not `python-httpx`.
- SQLi: drop the generic tokens (`table_name`, `column_name`, a bare `/*`) unless combined with `union|select|information_schema`.
- **Reputation engine:** per-IP score with exponential decay (`half_life_minutes` = 60), persisted to `data_dir/reputation.json`. The engine feeds it every inbound event; weights come from `[reputation.weights]` keyed by threat type, plus extra signals emitted by the web module (`http_444` and `http_404_burst`, ≥20 404s/min). An IP is blocked when its score is ≥ `block_threshold` (100). Repeat offenders get escalating durations (1 h → 24 h → 7 d → permanent, via the existing strike system).
- Web and auth source IPs are checked against the in-memory threat-feed lookup. A feed hit adds `feed_weight × feed_hit_multiplier` to the score (it does not block on its own).
- Threat intel: cache the parsed lookup and rebuild it only when a feed file's mtime changes. Honour `update_interval`.

### WP-D: Owner protection and noise (`src/modules/process/`, `src/modules/network/`, `src/modules/rootkit/`)
- `process.benign_exec_patterns` (regexes) default to `^/tmp/go-build\d+/`, `^/tmp/\.mount_`, `^/tmp/cargo-install`, `^/tmp/rustc`, `^/tmp/pytest-of-`, `^/tmp/nix-build-`, `^/tmp/bazel`, `^/tmp/\.org\.chromium\.`, `^/tmp/tmp\w+/target/(debug|release)/`.
- `process.protect_user_sessions = true`: never kill processes with uid ≥ 1000 that descend from an interactive session (ancestor one of gnome-session*, systemd --user, sshd-session/sshd, login, tmux, screen, code, claude, cursor, any *term*). Downgrade the kill to Alert and tag `protected_user_session: true`.
- Miner detection: require real miner evidence, i.e. `stratum+(tcp|ssl|tls)://`, `--donate-level`, a known miner binary name, or `-o`/`--url` with `:3333|:4444|:5555|:7777|:14444|pool\.` together with an algo flag. `--pool` alone no longer counts (that was the `--pooler-config` false positive).
- Add build tools to `dev_parent_allowlist`: go, cargo, rustc, make, cmake, ninja, gradle, mvn, npm, pnpm, yarn, bun, deno, node.
- `network.new_outbound_ignore_processes`: browsers, IDEs, chat apps, docker/containerd, snapd, spotify, steam, ollama, claude, guardian-*, plus the `new_outbound_alert_severity` "info".
- Rootkit: hidden-process check must exclude thread IDs (consult `/proc/*/task`), and `hidden_process` maps to Alert by default.

### WP-E: AbuseIPDB and dashboard (`src/alerting/abuseipdb.rs`, `src/web/`)
- `[abuseipdb] enabled = false` by default. Fields: `api_key` (or env `AEGIS_ABUSEIPDB_KEY`), `min_severity = "high"`, `report_on_block_only = true`, `cooldown_minutes = 15` (AbuseIPDB's own rule), `daily_limit = 1000`, `categories` map from threat key to AbuseIPDB categories.
- Reports only public, non-whitelisted IPs whose block actually installed. The comment is sanitized: threat type, the attacker's request path truncated to 120 chars, our Host header and hostnames stripped, no server names or local paths.
- Dashboard `/defense` page:
  - AbuseIPDB toggle, masked API key entry, today's report count, last 20 reports.
  - Firewall backend in use, element counts of block/feed/allow sets, top-scored IPs from the reputation engine, port-scan detections.
- Config writes go through the existing config API path (atomic write and validation).

### WP-F: Engine, config, CI
- Per-module scan intervals: `[general.scan_intervals]` (seconds) with defaults auth 2, web 2, network 15, process 15, threat_intel 30, anomaly 60, other 60.
- `aegis config-upgrade`:
  - Recursive merge.
  - Add missing keys inside existing `[response.overrides]`.
  - `config_version` field with migrations from legacy (absent): `c2_beacon "block" → "alert"`, `scanner_probe "block" → "alert"` (the reputation engine blocks now), `firewall_backend "iptables" → "auto"`, append the new modules if absent.
  - Write a timestamped backup and print every change.
- CI: fmt and clippy clean, cargo-audit passing (upgrade yara-x if feasible; otherwise document the ignores: wasmtime is only in the optional `yara` feature, which isn't in published packages; lopdf only matters when parsing PDFs, which Aegis never does).
- Release: bump to 4.0.0 and tag via the existing release.yml (apt repo on gh-pages).

## 3. Non-goals for this release
eBPF/XDP, Cloudflare API edge blocking (proposed for 4.1), and kernel-level rootkit detection.
