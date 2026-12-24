<p align="center">
  <pre>
   ___    ____________  _____
  /   |  / ____/ ____/ /  _/ ____
 / /| | / __/ / / __   / / / ___/
/ ___ |/ /___/ /_/ / _/ / (__  )
/_/  |_/_____/\____/ /___//____/
  </pre>
</p>

<h3 align="center">Linux host intrusion detection and automated response</h3>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-4.3.6-blue">
  <img alt="Language" src="https://img.shields.io/badge/language-Rust-orange">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux-green">
  <img alt="Tests" src="https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/ChristosG/aegis/main/.github/badges/tests.json">
  <img alt="Semgrep" src="https://img.shields.io/badge/semgrep-0_findings-brightgreen">
</p>

Aegis is a single Rust daemon for one Linux server. It reads sshd's journal, nginx access logs, `/proc`,
the file system and public threat feeds. Every attacking IP gets a score, and once the evidence is strong
enough the IP is blocked: in the kernel (nftables sets), in nginx (a `geo` map that returns 444) and,
optionally, at Cloudflare's edge (an IP List plus one WAF rule per zone). It also kills crypto miners and
reverse shells, and alerts you by desktop notification, email, webhook, Slack or Telegram. There is no
database, no agent fleet and no cloud service. The config is one TOML file and the state is a handful of
JSON files.

It was built from, and is tuned against, a real deployment: a home server that serves about 20 sites
through Cloudflare Tunnel, nginx and Docker. The 4.x defaults come from replaying 67 days of that host's
journal and a week of its nginx logs.

---

## Contents

- [What's new](#whats-new)
- [Is Aegis for you?](#is-aegis-for-you)
- [How it protects you](#how-it-protects-you)
- [Quick start](#quick-start)
- [Behind Cloudflare or a reverse proxy](#behind-cloudflare-or-a-reverse-proxy)
- [Usage](#usage)
- [Detection modules](#detection-modules)
- [Automated response](#automated-response)
- [False positives: unblock and whitelist](#false-positives-unblock-and-whitelist)
- [Configuration reference](#configuration-reference)
- [Alerting](#alerting)
- [Web dashboard](#web-dashboard)
- [AbuseIPDB reporting (opt-in)](#abuseipdb-reporting-opt-in)
- [Footprint](#footprint)
- [Files and state](#files-and-state)
- [Service hardening](#service-hardening)
- [Building from source](#building-from-source)
- [Architecture](#architecture)
- [Contributing](#contributing)
- [License](#license)

---

## What's new

### 4.3.0

- **Smart file integrity, on by default.** Every minute Aegis checks (~20 ms) the files attackers change to
  keep access: sudoers, SSH keys and server config, cron, systemd units, `ld.so.preload`, PAM, login
  scripts, accounts, plus the system binaries. A changed binary is checked against the checksum dpkg
  recorded when its package was installed: an `apt upgrade` stays silent, a replaced binary is a Critical
  alert. Account changes are judged by meaning (a second uid-0 account, a system account that gets a
  password, a user added to `sudo` or `docker`). `sudo aegis integrity` runs the full check on demand.
  See [File integrity](#file-integrity-smart-mode).
- **Desktop alerts that say why they failed.** `aegis notify-test` now reports the reason a popup did not
  arrive. The shipped unit adds `CAP_SETUID CAP_SETGID` to `AmbientCapabilities`: systemd 255 drops
  `CAP_SETUID` from a sandboxed root service otherwise, and the daemon cannot reach your session.

### 4.2.0

Health alerts (an expired or revoked Cloudflare token pops up and shows a dashboard banner),
`aegis block`/`unblock` routed through the running daemon, `aegis setup cloudflare` and
`aegis setup nginx-blocklist`. See the [changelog](CHANGELOG.md).

### 4.1.0

- **Cloudflare edge blocking** (`[cloudflare]`, off by default). Aegis keeps one IP List per Cloudflare
  account equal to its active block list, plus one WAF custom rule `ip.src in $aegis_blocklist` per zone.
  Blocked attackers are then stopped at Cloudflare before they reach your host. Each account has its own
  token file and fails on its own, and only changes are sent. New commands: `aegis cloudflare check` and
  `aegis cloudflare sync [--dry-run]`. See [step 5 of the proxy guide](#5-block-at-cloudflares-edge-optional).
- **nginx config audit** (`[nginx_audit]`, on when `/etc/nginx/nginx.conf` exists). It flags sites that
  Aegis cannot see or protect: a vhost without the real-IP setup the other sites use, a vhost that skips
  the Aegis blocklist, or a vhost that logs to a file or format Aegis does not read. It only alerts and
  never blocks. `aegis check` prints the same report.

### 4.0 "Hyper Defense" in short

4.0.0 was built from an audit of 67 days of production journal (2.8M lines), a week of nginx logs and
70 days of sshd records. Design: [docs/specs/2026-12-20-hyper-defense.md](docs/specs/2026-12-20-hyper-defense.md).

- **nftset kernel firewall**: one `inet aegis_hd` table with timeout sets (the kernel expires blocks), a
  `prerouting` hook that also covers Docker-published ports, IPv4 and IPv6, preemptive drops of high-weight
  threat-feed CIDRs, and kernel-side port-scan detection. Old `AEGIS_BLOCK` iptables rules migrate
  automatically.
- **SSH from journald**: on Ubuntu 24.04+ sshd logs only to the journal, so 3.x never saw SSH attacks.
  It now also catches low-and-slow brute force (24 h window), and a successful login trusts that IP for 30 days.
- **Reputation engine**: a decaying per-IP score from web, SSH, network and feed signals. A single weak
  signal no longer blocks anyone. On a replayed week of real traffic it blocked 85 scanners and 0 of 41
  legitimate clients.
- **Web hardening**: multi-round URL decoding, `sensitive_file_probe` (`.env`, `.git/config`, keys, cloud
  metadata SSRF), and probe matching that looks at the response status, so a real app at `/console` is
  not treated as a probe.
- **nginx geo blocklist** for sites behind a CDN, **verified search-engine crawlers** (reverse and forward
  DNS), **AbuseIPDB reporting** (off by default) and a `/defense` dashboard page.
- **Owner protection**: `go test` binaries, build tools and your interactive sessions are no longer killed.
- 4.0.1/4.0.2 fixed upgrades: `apt upgrade` restores the service's previous state, and the config is
  never overwritten. The zero-tolerance default is now `reverse_shell` only.

Older history (2.x and 3.x): [CHANGELOG.md](CHANGELOG.md).

---

## Is Aegis for you?

**Good fit:** a Debian/Ubuntu server or desktop that runs sshd and nginx (directly or through Cloudflare
or a tunnel), maybe some Docker containers, and has one admin who wants attackers blocked automatically
and to hear about anything serious.

**Know the limits before you install:**

- **Linux only, root daemon.** The service runs as root (under a systemd sandbox, see
  [Service hardening](#service-hardening)) because it changes firewall state, reads `/proc` and every log,
  and can kill processes. Packages exist for amd64 and arm64 Debian/Ubuntu with systemd.
- **Detection is heuristic.** Thresholds, patterns and scores catch real attacks, but they can and do hit
  legitimate traffic now and then. Expect to whitelist a few IPs, and know [how to unblock](#false-positives-unblock-and-whitelist).
  Use `dry_run = true` first if you want to watch before Aegis acts.
- **Kernel blocks do not reach traffic that comes through a CDN or tunnel.** Behind Cloudflare (proxy or
  Tunnel) every web request reaches your host from Cloudflare or from `cloudflared` on localhost, not from
  the attacker. That is why the nginx blocklist and Cloudflare edge layers exist. Without them, a
  proxied site is detected but not protected. See [Behind Cloudflare or a reverse proxy](#behind-cloudflare-or-a-reverse-proxy).
- **Web detection reads nginx logs only** (combined format, optionally with `$host`). Apache, Caddy and
  others are untested.
- **What is tested:** several hundred unit and integration tests run in CI (the count is in the badge). The nftset firewall
  was validated on a real kernel in an isolated network namespace. The package upgrade path was rehearsed
  against a modelled systemd and checked on a real host. Thresholds were calibrated by replaying one
  production host's logs. One host is not every host, so watch the first days of alerts.
- **Nothing goes to a third party unless you enable it.** By default the only outbound traffic is the
  threat-feed downloads, plus reverse-DNS lookups through your resolver to verify crawlers. AbuseIPDB
  reporting, Cloudflare sync and the alert channels are all off by default.

---

## How it protects you

```
 DETECTION (what Aegis reads)                    DECISION                    ENFORCEMENT
 ────────────────────────────                    ────────                    ───────────
 sshd via journald, auth.log  ──┐
 nginx access logs            ──┤                                       ┌─> kernel: nftset table
 /proc/net (connections)      ──┤      ┌────────────────────────┐      │   inet aegis_hd (or iptables)
 /proc (processes)            ──┼────> │ per-threat action      │      │   drops direct traffic,
 file integrity (smart)       ──┤      │  + reputation score    │──────┤   incl. Docker ports
 threat-intel feeds (6)       ──┤      │  + strike escalation   │      │
 kernel port-scan sets        ──┤      │  + safety checks       │      ├─> nginx: geo map, 444
 nginx config audit           ──┘      └───────────┬────────────┘      │   (proxied / tunnelled sites)
                                                   │                   │
                                                   │                   ├─> Cloudflare: IP List +
                                                   │                   │   WAF rule per zone (opt-in)
                                                   │                   │
                                                   │                   └─> kill (miners, reverse shells)
                                                   ▼
                       alerts: terminal, threats.jsonl, desktop, email, webhook, Slack, Telegram
                       reports: AbuseIPDB (opt-in)        dashboard: aegis-full package
```

1. **Detect.** Each module turns what it reads into threat events (`brute_force`, `sqli_attempt`,
   `scanner_probe`, `reverse_shell`, ...), each with a severity and, for network attacks, a source IP.
2. **Score.** Clear attacks (path traversal, SQL injection, sensitive-file grabs, a scanner User-Agent,
   SSH brute force) block on their own. Weak signals (one probe path, a 444, a burst of 404s, one failed
   SSH login, a feed listing) only add points to the IP's [reputation](#reputation-engine). The IP is
   blocked when its score reaches 100. Scores halve every hour.
3. **Check before blocking.** The whitelist, IPs you logged in from, the safety pin, Cloudflare's own
   ranges (inbound), verified search crawlers, non-routable networks and a rate limit are all checked
   first. See [Safety checks](#safety-checks).
4. **Block.** A block lasts `default_block_duration` (24 h). A third block of the same IP within 30 days
   is permanent. `reverse_shell` is permanent on the first hit.
5. **Enforce on every layer you enabled.** The kernel at once; the nginx map within about 10–40 s (sync
   every 10 s, reloads at most every `min_reload_interval_secs`); Cloudflare within `interval_secs` (60 s).
6. **Tell you** on the alert channels you configured.

---

## Quick start

### 1. Install from the APT repository (Debian/Ubuntu, amd64/arm64)

The repository is signed, and the release workflow publishes to it on every tagged release.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://christosg.github.io/aegis/gpg.key | sudo gpg --dearmor -o /etc/apt/keyrings/aegis.gpg
echo "deb [signed-by=/etc/apt/keyrings/aegis.gpg] https://christosg.github.io/aegis stable main" | sudo tee /etc/apt/sources.list.d/aegis.list
sudo apt update
sudo apt install aegis-full     # with the web dashboard
# or: sudo apt install aegis    # CLI and daemon only, no dashboard
```

| Package | Contains |
|---------|----------|
| `aegis` | the daemon and CLI (no web dashboard) |
| `aegis-full` | the same, built with the `web-dashboard` feature |

The two packages conflict, so install one of them. Both put the binary at `/usr/local/bin/aegis`, the
unit at `/lib/systemd/system/aegis.service` and the default config at
`/usr/share/aegis/aegis.toml.default`. That default is copied to `/etc/aegis/aegis.toml` only if no
config exists there yet. The package *recommends* `fail2ban`, so apt installs it unless you pass
`--no-install-recommends` (see the note on fail2ban below).

### 2. First run

```bash
sudo aegis init                       # one-time host setup (see below)
sudo nano /etc/aegis/aegis.toml       # review: whitelist, modules, access_log_paths
sudo aegis check                      # validate the config (+ nginx audit report)
sudo systemctl enable --now aegis
systemctl status aegis
sudo journalctl -u aegis -f           # live log
sudo aegis status                     # posture, threat counts, blocked IP count
```

`aegis init` runs once, on a fresh install, and never on upgrades. It is idempotent and each phase can
be skipped:

| Phase | What it does | Skip with |
|-------|--------------|-----------|
| 1 Prerequisites | checks for root and the needed tools; installs fail2ban with `apt-get` if missing | |
| 2 Config & data | creates `/etc/aegis/aegis.toml` if missing, and the data directory | |
| 3 Kernel hardening | writes 17 sysctls to `/etc/sysctl.d/99-aegis-hardening.conf` | `--skip-sysctl` |
| 4 Baseline | asks whether to enable file integrity monitoring, then hashes the watched paths | `--skip-baseline` |
| 5 Firewall cleanup | de-duplicates a legacy `AEGIS_BLOCK` chain, audits the INPUT policy | `--skip-firewall-cleanup` |
| 6 fail2ban | installs an `aegis-threat` filter and jail | `--skip-fail2ban` |
| 7 Service | installs `/usr/local/bin/aegis` and enables `aegis.service` (does not start it) | `--skip-service` |
| 8 Dashboard | asks whether to enable the dashboard and prints its URL | `--skip-dashboard` |

Two of these deserve a decision:

- **Kernel hardening** includes `kernel.yama.ptrace_scope = 2` (only root can attach `gdb`/`strace`) and
  `kernel.unprivileged_bpf_disabled = 1`. On a development machine you may want `--skip-sysctl`. To undo
  it later: `sudo rm /etc/sysctl.d/99-aegis-hardening.conf && sudo sysctl --system`.
- **The fail2ban jail** bans for 24 h *every* source IP that appears in `threats.jsonl`
  (`maxretry = 1`, iptables INPUT), whatever its severity. Since 4.1 its `ignoreip` holds your
  `[response] whitelist` and `inbound_never_block`, but it still ignores reputation scores and crawler
  verification. Aegis does its own blocking, so most setups are better off with `--skip-fail2ban`.
  A jail installed before 4.1 has no `ignoreip`: remove it with
  `sudo rm /etc/fail2ban/jail.d/aegis-threat.conf /etc/fail2ban/filter.d/aegis-threat.conf && sudo fail2ban-client reload`.

### 3. Where things live

| Path | What |
|------|------|
| `/etc/aegis/aegis.toml` | the config ([annotated default](aegis.toml)) |
| `/root/.aegis/` | state: block list, threat log, reputation, strikes, feeds ([details](#files-and-state)) |
| `/etc/aegis/api.token` | dashboard token (generated on first start, used only when the dashboard binds beyond localhost) |
| `/etc/aegis/mail.env` | SMTP credentials written by `aegis init-mail` (mode 0600) |
| `/etc/aegis/nginx-blocklist.conf` | generated nginx `geo` map (if `[response.nginx_blocklist]` is enabled) |
| `/etc/aegis/cloudflare.token` | your Cloudflare token (if you set up edge blocking) |
| `journalctl -u aegis` | the daemon's log |

`data_dir` is `~/.aegis` of the user Aegis runs as, which is `/root/.aegis` for the service. Run CLI
commands with `sudo` so they read the same state. If your `sudo` keeps your own `HOME`, use `sudo -H`.

### Upgrades

```bash
sudo apt update && sudo apt install --only-upgrade aegis-full   # or aegis
```

- **Your config is never overwritten.** Since 4.0.1 it is not a dpkg conffile, so apt never asks "keep or
  replace?". On upgrade the package runs `aegis config-upgrade`. That command adds the options new in the
  release (comments included), adds new default entries to lists you already have (once: an entry you
  delete afterwards stays deleted), migrates only values that still equal a known-bad old default, writes
  a timestamped backup next to the file and prints every change. Run it yourself at any time:
  `sudo aegis config-upgrade --dry-run`.
- **The service state survives.** If Aegis was enabled and running before the upgrade, it is restarted
  on the new version. If it was stopped, it stays stopped. Blocked IPs persist across restarts.
- Do not run `aegis init` on upgrades.

### Other install methods

<details>
<summary>.deb download, install script, uninstall</summary>

**.deb from a release:** download the `.deb` for your architecture from the
[latest release](https://github.com/ChristosG/aegis/releases/latest) (each release has a `SHA256SUMS` file),
then:

```bash
sudo apt install ./aegis-full_*.deb
```

**Install script (any systemd distro):** downloads the release tarball, installs the binary, config and
unit, and runs `aegis init` on a first install. It does **not** verify checksums, so prefer APT where you can.

```bash
curl -fsSL https://raw.githubusercontent.com/ChristosG/aegis/main/install.sh | sudo bash              # CLI only
curl -fsSL https://raw.githubusercontent.com/ChristosG/aegis/main/install.sh | sudo bash -s -- --full # with dashboard
```

**Self-update** (tarball installs only): `sudo aegis update --check`, then `sudo aegis update`. It
downloads the release tarball from GitHub and refuses to install it if the hash does not match
`SHA256SUMS`. APT users should upgrade with apt.

**Uninstall:**

```bash
sudo apt remove aegis-full   # stops/disables the service, removes the nftables tables and AEGIS_BLOCK chains; keeps /etc/aegis
sudo apt purge aegis-full    # also removes /etc/aegis, /root/.aegis and the sysctl file
# install-script installs:
curl -fsSL https://raw.githubusercontent.com/ChristosG/aegis/main/uninstall.sh | sudo bash -s -- --yes
```

Stopping the service does **not** remove kernel blocks. The `inet aegis_hd` table stays, and its
elements expire on their own timeouts. To clear it by hand: `sudo nft delete table inet aegis_hd`.
</details>

---

## Behind Cloudflare or a reverse proxy

This is the setup Aegis was tuned on: Cloudflare (Tunnel or orange-cloud proxy) → nginx → apps, often in
Docker. A direct kernel block of the attacker does nothing here, because their packets never reach your
host. Cloudflare connects instead, or `cloudflared` from localhost, which is whitelisted. To protect such
sites you need three things: nginx must log the **real visitor IP**, Aegis must **read** those logs, and
blocks must be enforced **in nginx** and optionally **at Cloudflare**.

### 1. Restore the real visitor IP in nginx

Make one snippet and include it in every proxied `server {}` block (or put it once in `http {}`):

```nginx
# /etc/nginx/snippets/realip.conf
# Trust CF-Connecting-IP only from the hop that connects to nginx.
# Cloudflare Tunnel with cloudflared on this host:
set_real_ip_from 127.0.0.1;
set_real_ip_from ::1;
# Orange-cloud proxy (no tunnel): list Cloudflare's ranges instead,
# from https://www.cloudflare.com/ips/ , for example:
# set_real_ip_from 173.245.48.0/20;
# set_real_ip_from 2400:cb00::/32;
real_ip_header CF-Connecting-IP;
```

Never trust the header from everyone (`set_real_ip_from 0.0.0.0/0`). Anyone could then pick the IP that
Aegis blocks.

### 2. Log in a format Aegis reads

The web module reads the files in `[web] access_log_paths` (default `/var/log/nginx/access.log`). Each
line can be nginx `combined`, or combined with a leading (recommended) or trailing `$host`. With a host
field, every web event also gets a `vhost` detail. The simplest setup is one shared log:

```nginx
# http {}
log_format aegis '$host $remote_addr - $remote_user [$time_local] '
                 '"$request" $status $body_bytes_sent '
                 '"$http_referer" "$http_user_agent"';
access_log /var/log/nginx/access.log aegis;
```

A site with its own `access_log` file is invisible to Aegis until you add that file to `access_log_paths`
(exact paths, no globs). Its format must also be combined-compatible: extra fields at the *end* of the
line are fine.

**Secrets in URLs:** if an app passes a token in the query string, mask it rather than drop the query
string. The SQLi and traversal checks need the query. Use a `map` with **named** captures (numbered
captures like `$1` fail in a map value):

```nginx
# http {}
map $request $request_masked {
    default $request;
    "~^(?<pre>.*[?&]token=)[^& ]*(?<post>.*)$" "${pre}REDACTED${post}";
}
log_format aegis_masked '$host $remote_addr - $remote_user [$time_local] '
                        '"$request_masked" $status $body_bytes_sent '
                        '"$http_referer" "$http_user_agent"';
# in the server that needs it:
access_log /var/log/nginx/access.log aegis_masked;
```

### 3. Enforce blocks in nginx (`[response.nginx_blocklist]`)

With this on, Aegis writes every active block into an nginx `geo` map and reloads nginx when the map
changes (at most once per `min_reload_interval_secs`). `geo` keys on `$remote_addr`, which realip has
already replaced with the visitor's address.

**One command:** `sudo aegis setup nginx-blocklist` does steps 1-4 below. It enables the writer, creates
`conf.d/00-aegis-blocklist.conf` (only if `nginx.conf` includes `conf.d/*.conf` inside `http {}`), and
adds `if ($aegis_blocked) { return 444; }` to the snippet that brings `real_ip_header` into your sites,
if that snippet is only included inside `server {}` blocks. Vhost files are never edited: sites the
snippet does not reach are listed with the line to add. Every changed file is backed up, `nginx -t` must
pass or everything is restored, and then nginx is reloaded and Aegis restarted. `--dry-run` shows the
diff and writes nothing. The manual steps:

1. Enable it in `/etc/aegis/aegis.toml` and restart Aegis. The map file appears within about 10 seconds:
   ```toml
   [response.nginx_blocklist]
   enabled = true
   path = "/etc/aegis/nginx-blocklist.conf"
   reload_command = ["systemctl", "reload", "nginx"]
   min_reload_interval_secs = 30
   ```
   ```bash
   sudo systemctl restart aegis && sleep 15 && head -5 /etc/aegis/nginx-blocklist.conf
   ```
2. Load the map once in `http {}`. On Debian/Ubuntu a file in `conf.d/` is included there:
   ```nginx
   # /etc/nginx/conf.d/00-aegis-blocklist.conf
   include /etc/aegis/nginx-blocklist.conf;
   ```
3. Refuse blocked visitors in every proxied server, for example through a second snippet:
   ```nginx
   # /etc/nginx/snippets/aegis-guard.conf
   if ($aegis_blocked) { return 444; }
   ```
   ```nginx
   server {
       server_name example.com;
       include snippets/realip.conf;
       include snippets/aegis-guard.conf;
       ...
   }
   ```
4. `sudo nginx -t && sudo systemctl reload nginx`

`444` closes the connection without a response, so behind Cloudflare the blocked visitor gets
Cloudflare's own error page. For safety, the reload command must be one of `systemctl reload nginx` or
`nginx -s reload` (bare or with the usual absolute paths), and `path` must be a `.conf` file under
`/etc/aegis/` or `/etc/nginx/`. Keep the default under `/etc/aegis/`: the systemd unit makes `/etc/nginx`
read-only for the daemon.

### 4. Let search engines through

Some crawlers would trip the probe or 404 rules. An IP whose User-Agent names a known crawler (Googlebot,
bingbot, Applebot, YandexBot, Baiduspider, ...) is exempt from inbound blocks only after its reverse DNS
ends in one of `verified_crawler_domains` **and** that name resolves back to the same IP. Results are
cached for 24 h (failures for 1 h). A fake "Googlebot" from a VPS fails the check and is treated like
anyone else. Google Cloud customer VMs (`googleusercontent.com`) are deliberately not exempt.

### 5. Block at Cloudflare's edge (optional)

This adds an outer layer: blocked IPs are stopped by Cloudflare and never reach the tunnel or your nginx.
Aegis owns **one IP List per account** (`list_name`, default `aegis_blocklist`) and **one WAF custom rule
per zone** (`ip.src in $aegis_blocklist`). It never touches other lists, rules or tokens.

**One command:** after creating the token (step 1), run `sudo aegis setup cloudflare`. It asks for the
account name, account ID, zones and the token (input hidden), stores the token in
`/etc/aegis/cloudflare.token` (or `cloudflare-<name>.token`, mode 0600), adds or updates the
`[[cloudflare.accounts]]` entry, and runs the read-only check. If the check fails, the config is restored
and the missing permission is named. If it passes, the block list is pushed once and Aegis is restarted.
Re-running it updates the entry instead of adding another. For scripts: `--account-id`, `--name`,
`--zones` and `--token-file <path>`. `--dry-run` runs the check and writes nothing. Or do it by hand:

1. **Create a dedicated API token** (My Profile → API Tokens → Create Token → Custom token). Do not reuse
   the token of a DNS updater, tunnel or certbot.

   | Scope | Permission | Access | Needed for |
   |-------|------------|--------|------------|
   | Account | Account Filter Lists | Edit | always |
   | Zone | Zone WAF | Edit | `manage_rules = true` (default) |
   | Zone | Zone | Read | `manage_rules = true` (default) |

   Account resources: the account. Zone resources: all zones of it, or only the ones you will list.
2. **Store it** (the file holds the token and nothing else):
   ```bash
   sudo install -m 600 /dev/null /etc/aegis/cloudflare.token
   sudoedit /etc/aegis/cloudflare.token
   ```
3. **Configure.** Set `enabled = true` in the existing `[cloudflare]` section. Then add one block per
   account **at the end of** `/etc/aegis/aegis.toml`, because any key placed after a `[[...]]` block
   belongs to that block:
   ```toml
   [cloudflare]
   enabled = true
   list_name = "aegis_blocklist"
   max_items = 9000
   interval_secs = 60
   manage_rules = true
   rule_action = "block"          # or "managed_challenge" (also: "js_challenge", "challenge")

   # ... every other section ...

   [[cloudflare.accounts]]
   name = "main"
   account_id = "0123456789abcdef0123456789abcdef"   # 32 hex digits (dashboard URL / zone overview)
   token_file = "/etc/aegis/cloudflare.token"
   zones = ["*"]                                       # or ["example.com", "example.org"]
   ```
4. **Check, read-only.** This names any missing permission and changes nothing:
   ```bash
   sudo aegis cloudflare check
   ```
5. **Push once, then let the daemon keep it in sync:**
   ```bash
   sudo aegis cloudflare sync --dry-run   # how many IPs would be pushed
   sudo aegis cloudflare sync
   sudo systemctl restart aegis           # the daemon syncs every interval_secs from now on
   ```

How the sync behaves:

- **It tells you when it breaks.** If the token expires, is revoked or loses a permission, the next two
  failing syncs raise an `integration_failure` alert: a desktop notification and a red dashboard banner
  ("Cloudflare token not working", with the fix). Network or Cloudflare outages alert only after
  30 minutes. The alert repeats daily until fixed, and a "resolved" notice follows the first good sync.
  Tokens with an expiry date are checked every 6 hours, with a warning from 7 days before they expire.
  Blocking on the host itself never depends on Cloudflare.

- **Diff-based.** New IPs are appended and removed ones are deleted by item id. A check with no change
  makes no API call. The list and zone rules are fully re-read every 6 hours to pick up dashboard edits.
  IPs added to the Aegis list by hand are removed.
- **Never pushed:** whitelisted IPs, `inbound_never_block` (Cloudflare's own edge ranges), private,
  loopback and link-local addresses, and expired blocks. When there are more than `max_items` blocks,
  permanent and newest blocks go first.
- **The rule** is created, or appended next to your existing custom rules without changing them. If you
  pause it in the dashboard, it stays paused: that is the supported way to pause edge blocking, apart
  from `enabled = false`.
- **Several accounts:** add one `[[cloudflare.accounts]]` per account, each with its own `token_file`. A
  failing account is logged and skipped while the others keep syncing. Local blocking never waits on
  Cloudflare.
- **Free plan limits:** 1 custom list and 10,000 list items per account, 5 custom rules per zone. If the
  account already has a custom list, set `list_name` to it or delete it.

### 6. Keep new sites honest: the nginx audit

When you add the 21st site and forget the realip include, Aegis sees every visitor of that site as the
whitelisted proxy and can neither detect nor block anything there. The `nginx_audit` module catches that.
It parses the nginx config, following `include`s, globs and symlinked `sites-enabled`. Each server block
that serves content (`proxy_pass`, `root`, `try_files`, ...) is checked for:

| Issue | Meaning |
|-------|---------|
| `real_ip_missing` | other sites (or `http {}`) use `real_ip_header`, this one does not |
| `blocklist_not_enforced` | `[response.nginx_blocklist]` is on, but this server has no `$aegis_blocked` check, or the `geo` map is not loaded in `http {}` |
| `log_not_monitored` | `access_log off`, or a file that is not in `[web] access_log_paths` |
| `log_format_unparseable` | a monitored log uses a `log_format` the web module cannot parse |

Catch-all deny servers and redirect-only blocks are skipped. The audit runs inside the daemon 30 s after
start, every `interval_secs` (1 h) and within about 60 s of an edit to any parsed file. It raises one
`nginx_config_issue` event listing every issue, with a suggested fix such as the include the other sites
use. It alerts once per new set of issues, reminds every `remind_after_hours` (24 h) and sends one
"resolved" event. It never blocks anything. Run it by hand with `sudo aegis check`.

Limits: the real-IP check works by comparison, so if *no* site restores the real IP, it cannot tell that
you are behind a proxy. It also does not verify your `set_real_ip_from` ranges.

---

## Usage

### Commands

Global options: `-c, --config <path>` (default search: `/etc/aegis/aegis.toml`,
`~/.config/aegis/aegis.toml`, then `./aegis.toml`; a `-c` path that does not exist is an error) and
`-v, --verbose`. `aegis check` and `aegis cloudflare` print which file they used. `aegis <command> --help` documents every flag.

| Command | Purpose |
|---------|---------|
| `aegis init [--skip-sysctl] [--skip-baseline] [--skip-service] [--skip-firewall-cleanup] [--skip-fail2ban] [--skip-dashboard]` | one-time host setup ([phases](#2-first-run)) |
| `aegis watch --foreground` | run the daemon (what `aegis.service` runs) |
| `aegis scan [--network] [--processes] [--files] [--auth] [--web] [--intel] [--dns] [--rootkit] [--ssh-session] [--auto-respond]` | one-shot scan of all enabled modules or the selected ones; reports only unless `--auto-respond` |
| `aegis status` | posture, threat counts by severity, blocked IP count, top attackers |
| `aegis threats` | table of recorded threat events from `threats.jsonl` |
| `aegis report [--format text\|html\|pdf] [-o FILE]` | full report, including every blocked IP and its expiry |
| `aegis block <ip> [-d <n>s\|m\|h\|d]` | block an IP by hand (default `24h`; [read this first](#unblocking-an-ip)) |
| `aegis unblock <ip>` | remove a block ([read this first](#unblocking-an-ip)) |
| `aegis whitelist list\|add <cidr>\|remove <cidr>` | edit `[response] whitelist` in the config file (plain IPs work) |
| `aegis check` | validate the config, then print the nginx audit report |
| `aegis config-upgrade [--dry-run]` | add new options to an existing config, with a backup |
| `aegis cloudflare check` | read-only health check of every Cloudflare account, list and zone rule |
| `aegis cloudflare sync [--dry-run]` | push the current block list to Cloudflare now |
| `aegis setup nginx-blocklist [--dry-run] [--nginx-conf PATH]` | turn on the nginx blocklist: enable it in the config, load the map in `http {}`, add the check to the shared real-IP snippet, `nginx -t`, reload; rolls back on failure ([step 3](#3-enforce-blocks-in-nginx-responsenginx_blocklist)) |
| `aegis setup cloudflare [--dry-run] [--name N] [--account-id ID] [--zones a.com,b.com] [--token-file PATH]` | turn on Cloudflare edge blocking: store the token (0600, never echoed), add the account, read-only check (restores the config if it fails), first push, restart ([step 5](#5-block-at-cloudflares-edge-optional)) |
| `aegis integrity` | check the system now: every package file against dpkg's checksums, accounts, `ld.so.preload`, unowned files in system paths (read-only; use sudo) |
| `aegis fi --on\|--off` | turn file integrity monitoring on/off in the config (restart aegis afterwards) |
| `aegis baseline` | classic mode only: create or refresh the classic baseline |
| `aegis audit [--profile server\|workstation] [--format text\|json\|html] [-o FILE]` | CIS-style compliance audit (SSH, firewall, permissions, services, kernel params) |
| `aegis init-mail` | interactive SMTP setup: credentials go to `/etc/aegis/mail.env` (0600) |
| `aegis update [--check] [--force]` | self-update from GitHub releases (tarball installs) |
| `aegis server --bind ... [--tls-cert ...] [--tls-key ...]` | gRPC fleet server, only in builds with the `server` feature (not in the packages) |

### Recipes

```bash
# What is Aegis doing right now?
systemctl status aegis
sudo journalctl -u aegis -f
sudo aegis status

# Which IPs are blocked, why, and until when?
sudo aegis report | sed -n '/BLOCKED IP ADDRESSES/,$p'
sudo nft list set inet aegis_hd block4          # what the kernel enforces (block6 for IPv6)

# Block someone by hand for a week (see "Unblocking an IP" if the daemon is running)
sudo aegis block 203.0.113.50 -d 7d

# Never block my office range
sudo aegis whitelist add 198.51.100.0/24 && sudo systemctl restart aegis

# Weekly HTML report
sudo aegis report --format html -o /tmp/aegis-report.html

# Dashboard on a remote box: keep it on localhost and tunnel to it
ssh -L 9443:127.0.0.1:9443 you@server   # then open http://127.0.0.1:9443
```

---

## Detection modules

A module runs when it is listed in `[general] modules` **and** its section has `enabled = true`. The
exceptions are `nginx_audit` and `kernel_guard`, which run on their own conditions. "Default" below
means the shipped `aegis.toml`.

| Module | What it watches | Default |
|--------|-----------------|---------|
| `auth` | sshd via journald (`auto`: used when `journalctl` exists) plus `/var/log/auth.log` / `/var/log/secure`. Brute force (5 failures in 300 s; low-and-slow: 8 weighted attempts in 24 h), per-attempt `ssh_invalid_user` / `ssh_failed_auth` signals, malformed handshakes, root logins, logins from new IPs. A successful login from a public IP trusts it for 30 days. | on |
| `web` | nginx access logs (only new bytes, every 2 s): SQL injection, path traversal, sensitive-file probes, scanner User-Agents, probe paths refused by the server, 404 bursts, 444s, per-IP request rate (DDoS) with per-endpoint thresholds. | on |
| `network` | `/proc/net/tcp{,6}`: suspicious outbound ports, C2 beacons (time-series analysis of connection intervals over the last hour: Medium while a short burst, High once sustained for 10 min, Critical after 30 min; capped at Medium for programs in your own local terminal or desktop session), connection rate, new outbound destinations (info only), SYN flood and port scan (alert only, the source is spoofable). | on |
| `process` | `/proc`: crypto miners (needs real miner evidence), reverse shells, binaries running from `/tmp`, `/dev/shm`, `/var/tmp`, `/run/shm`, deleted executables. Build artefacts and your interactive sessions are protected. | on |
| `threat_intel` | 6 public feeds (FireHOL L1, Spamhaus DROP, blocklist.de, CINS Army, Emerging Threats, Tor exits), refreshed every 6 h and checked against live connections. Feed hits on web and SSH IPs add reputation. | on |
| `kernel_guard` | with the nftset backend: drops new inbound connections from feed CIDRs with weight >= 90, and detects port scans in the kernel (15 distinct ports in 60 s, alert only). | on with nftset |
| `nginx_audit` | the nginx config ([see above](#6-keep-new-sites-honest-the-nginx-audit)) | on if `/etc/nginx/nginx.conf` exists |
| `file_integrity` | smart mode: persistence files and system binaries, package-verified ([details](#file-integrity-smart-mode)) | on (fresh installs; upgrades: `aegis fi --on`) |
| `anomaly` | logins outside `normal_login_hours`, cron, sudoers, new users, kernel modules | off |
| `honeypot` | decoy listeners on ports 2222, 2223, 8022; any connection blocks | off |
| `cert` | TLS certificate expiry of listed domains (`warn_days = 14`) | off |
| `dns` | DGA domains (entropy) and DNS tunnelling in `/var/log/syslog` | off (add to `modules`) |
| `rootkit` | hidden processes, `LD_PRELOAD`, `/proc/kallsyms`, hidden files in temp dirs | off |
| `ssh_session` | suspicious commands (curl\|bash, `history -c`, `chmod +s`, ...) in auth/audit logs | off |

Scan intervals per module are in `[general.scan_intervals]` (auth 2 s, web 2 s, network 15 s, process
15 s, threat_intel 30 s, others 60 s). auth and web only read bytes appended since the last scan, so a
short interval is cheap.

Optional build features `ebpf`, `tls-fingerprint` and `yara` add experimental modules. They are not in
the published packages and are not covered by this README.

### File integrity (smart mode)

Classic file integrity hashes all of `/etc` and `/usr/bin` and alerts on every `apt upgrade`, so people
turn it off. Smart mode watches less, and asks the package manager before raising an alarm.

**What is watched** (about 5,000 paths on a desktop Ubuntu):

| Area | Paths | Unexplained change |
|------|-------|--------------------|
| Accounts | `/etc/passwd`, `/etc/shadow`, `/etc/group` (judged by meaning, below) | up to Critical |
| sudo | `/etc/sudoers`, `/etc/sudoers.d/` | High |
| SSH | `/etc/ssh/` (config, CA keys, host keys); `authorized_keys` of root and every regular user | High (key added), Low (key removed) |
| Preload | `/etc/ld.so.preload`, `/etc/ld.so.conf(.d)` | Critical / High |
| Scheduled jobs | `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/crontabs`, `/etc/anacrontab` | High |
| Services | `/etc/systemd/system`, `/usr/lib/systemd/system`, `/etc/init.d`, `rc.local`, user units | High |
| PAM | `/etc/pam.d`, PAM modules (`/usr/lib/*/security`) | High |
| Login hooks | `/etc/profile(.d)`, `/etc/bash.bashrc`, `/etc/environment`, root's `.bashrc`/`.profile`, autostart | Medium |
| Binaries | `/usr/bin`, `/usr/sbin` (package-verified) | High (not from a package) |
| `/usr/local/bin`, `/usr/local/sbin` | a file shadowing `sudo`, `ssh`, `ls`, ... (PATH hijack) | Critical; other shadowing Medium, new tools Low |
| Yours | `extra_paths = [...]` | Medium |

**How a change is judged:**

1. Every minute, `lstat` each path (~20 ms) and compare size, mtime, ctime, inode, mode and owner.
   Only files whose metadata moved are read and hashed.
2. Same content, new metadata: silent, unless the file **became setuid/setgid** (Critical), **writable by
   everyone** (High) or **no longer owned by root** (High).
3. New content: look the file up in dpkg's records (`/var/lib/dpkg/info/*.md5sums`, conffiles,
   diversions).
   - **Matches its package:** an apt update, silent. If dpkg did *not* run since the last scan yet the file
     matches, the dpkg database itself may have been edited to hide a swap: High.
   - **Differs from its package:** `package_file_tampered`, **Critical**. Check with `dpkg -V <package>`.
   - **Not a package file, or an edited conffile:** judged by its area (table above). While dpkg is running,
     scans wait; changes made during a package run are lowered to Low, with "(during a package
     install/upgrade)" in the message. Preload and account backdoors are never lowered.
4. **Accounts by meaning**, never by bytes: a new uid-0 account or an empty password is Critical, and so
   is a system account (uid 1-999) given a password. A system account that gets a login shell, or a user
   added to `sudo`, `admin`, `wheel`, `docker`, `lxd`, `libvirt`, `disk`, `shadow` or `root`, is High.
   A new user with a login shell is High, or Low during a package run (e.g. `postgres`). Root's password
   changing is Medium. Password hashes are never stored, only a SHA-256 of each shadow field.
5. Each finding is reported once, and the baseline takes the new state.

**First run:** hashes the watched files once (seconds; minutes on a cold disk with big binaries in
`/usr/local/bin`), in the background, and reports what is *already* wrong: package files that do not match,
unowned files in `/usr/bin`/`/usr/sbin`/PAM directories, an `ld.so.preload`, extra uid-0 accounts.
`sudo aegis integrity` runs the same check at any time and changes nothing.

High and Critical findings also pop up on the desktop. Masked units (`-> /dev/null`), links to package
units and snapd's own units are ignored. A unit counts as snapd's only by its content, never by a marker
in it. It may use only the keys snapd writes, and every command must be `/usr/bin/snap run ...`.
An image mount must be a read-only `/var/lib/snapd/snaps/<name>_<rev>.snap` at `/snap/<name>/<rev>`,
for a revision that `snap list --all` shows. Anything else is judged like any other unit. A snapd
mount-control bind into `/var/snap`, or a revision snapd does not list, is reported at Low. Without dpkg (non-Debian systems), binaries are
not watched; the persistence files still are. `mode = "classic"` restores the old behaviour.

**Limits:** a root attacker who rewrites a file *and* its md5sums *and* touches dpkg.log during a package
run would pass. Aegis is a tripwire on the same machine, not a remote attestation.

---

## Automated response

### Actions

Each threat type maps to one action. Without an override, the severity decides:
info/low → `log`, medium → `alert`, high → `block`, critical → `block+kill`.

| Action | Effect |
|--------|--------|
| `log` | recorded in `threats.jsonl` |
| `alert` | recorded and sent to the alert channels |
| `block` | source IP blocked on every enforcement layer |
| `kill` | offending process terminated (SIGTERM, then SIGKILL after 2 s) |

Shipped overrides (`[response.overrides]`):

| Threat type | Action | Why |
|-------------|--------|-----|
| `reverse_shell`, `crypto_miner`, `suspicious_binary` | kill | |
| `brute_force`, `web_ddos`, `sqli_attempt`, `path_traversal`, `honeypot_connection` | block | |
| `scanner_probe` | alert | one probe is weak evidence; [reputation](#reputation-engine) blocks repeat probers |
| `port_scan`, `syn_flood` | alert | SYN-only evidence can be spoofed |
| `c2_beacon` | alert | the detector is still being validated against legitimate API clients |
| `ssh_invalid_user`, `ssh_failed_auth`, `tor_exit` | log | per-attempt signals feed reputation |
| `file_modified`, `file_added`, `file_deleted`, `hidden_process`, `nginx_config_issue` | alert | |

`sensitive_file_probe`, `reputation_block` and threat-feed matches are high severity, so they block by
default.

### Reputation engine

Every inbound event adds `weight × count` points to its source IP, and scores halve every
`half_life_minutes` (60). At `block_threshold` (100) a `reputation_block` goes through the normal response
path, with all safety checks, strikes and AbuseIPDB. Shipped weights:

| Signal | Points | Signal | Points |
|--------|--------|--------|--------|
| `scanner_probe` (refused probe path) | 35 (3 → block) | `ssh_invalid_user` | 50 |
| `scanner_ua` (scanner User-Agent) | 100 | `ssh_failed_auth` | 20 |
| `http_444` (max 10 per 5 min) | 20 | `ssh_protocol_probe` | 15 |
| `http_404_burst` (>= 10 in 5 min, >= 70 % of requests) | 60 | `brute_force` | 100 |
| `http_404_flood` (>= 25 in 5 min, >= 70 % of requests) | 100 | `port_scan` | 100 |
| `sensitive_file_probe`, `path_traversal`, `sqli_attempt` | 100 | `honeypot_connection` | 100 |
| `web_ddos` | 60 | | |

The table is stored in `reputation.json`, and the top scores are on the dashboard's `/defense` page.

### Block duration and strikes

- Every automatic block lasts `default_block_duration` (24 h). With the nftset backend the kernel expires
  the element itself.
- **Strikes:** a block that would be the `repeat_offender_threshold`-th (3rd) within
  `repeat_offender_window` (30 d) is permanent instead.
- **Zero tolerance:** threat types in `zero_tolerance_threats` are permanent on the first hit. The default
  is `["reverse_shell"]` only. Web attacks are not on the list, because a malicious page can make an
  innocent visitor's browser request `/?f=../../etc/passwd` from your site. They get a 24 h block, and
  repeat offenders reach permanent through strikes. Stricter opt-in:
  `zero_tolerance_threats = ["path_traversal", "sqli_attempt", "reverse_shell"]`.
- Manual blocks (`aegis block`) use exactly the duration you give.

### Safety checks

Before any automatic block, Aegis checks:

1. **Already blocked:** nothing to do.
2. **`whitelist`** (user-curated, default: loopback and RFC 1918 ranges): never blocked. In the nftset
   backend the whitelist is also in the kernel allow sets, so even manual or feed blocks cannot drop it.
3. **Trusted logins:** an IP you logged in to SSH from (public IPs only) is not auto-blocked for
   `trust_successful_logins_days` (30); the block becomes an alert.
4. **Never-block networks:** loopback and link-local (`[network] excluded_destinations`). CGNAT, ULA,
   link-local and your host's networks are refused instead of being "blocked" without effect.
5. **Direction-aware safety pin.** For outbound threat types (C2 beacon, suspicious connection, threat-intel
   match, DNS, ...), `well_known_destinations` protects the CDNs, clouds and code hosts the host itself
   talks to (Anthropic, Cloudflare, GitHub, AWS CloudFront, Google, Fastly). For inbound threat types,
   `inbound_never_block` (default: Cloudflare's published ranges, so a proxied site is never cut off) and
   [verified crawlers](#4-let-search-engines-through) are exempt. Cloud VMs scanning you are not.
6. **Rate limit:** at most `max_blocks_per_minute` (100) blocks per minute.

Spoofable evidence (SYN-only scans, SYN-flood sources, half-open connections) never leads to a block.
`dry_run = true` logs what would happen and changes nothing.

### Firewall backends (`firewall_backend`)

| Value | What it does |
|-------|--------------|
| `auto` (default) | `nftset` when `nft list tables` works, else `iptables` |
| `nftset` | table `inet aegis_hd`: sets `block4/6` (per-element timeouts), `allow4/6`, `feed4/6`, `probe4/6`, one `guard` chain at `prerouting` priority -150, so traffic to Docker-published ports is covered too. Migrates and removes a legacy `AEGIS_BLOCK` chain on first start. |
| `iptables` | `AEGIS_BLOCK` chain in INPUT and `DOCKER-USER`, iptables and ip6tables |
| `nftables` | legacy per-rule `inet aegis` table |
| `ufw` | `ufw deny from <ip>` |

Process kills are separate from the firewall, with three protections for your own work. A reverse-shell
match whose parent is an interactive dev tool (`dev_parent_allowlist`: editors, Claude Code, Jupyter,
build tools, ...) is demoted to an alert unless `strict_under_dev_tools = true`. Verified build artefacts
(`benign_exec_patterns`, e.g. `go test` binaries in `/tmp/go-build*/`) are info-only. A login user's
suspicious binary that descends from an interactive session is not killed (`protect_user_sessions`).
SSH sessions do not count as interactive here, and reverse shells and miners are always killed.

---

## False positives: unblock and whitelist

Aegis will occasionally block someone it should not. Common causes: a real app path that looks like a
probe, a monitoring service, or your own IP after a few failed SSH logins. To find out why an IP was
blocked:

```bash
sudo aegis report | grep 203.0.113.7          # block reason, auto/manual, expiry
sudo grep '"source_ip":"203.0.113.7"' /root/.aegis/threats.jsonl | tail
```

### Unblocking an IP

The daemon keeps the block list in memory and feeds the nginx map and Cloudflare from it. Since 4.2
both ways below go through the daemon, so every layer changes at once: kernel set, nginx map (within
10 s) and Cloudflare list (within a minute).

- **CLI:** `sudo aegis unblock 203.0.113.7`. With the daemon running, the CLI hands the request to it
  (a root-only mailbox in the data dir) and prints the daemon's answer. A manual unblock also resets
  the IP's reputation score, so one more hit does not re-block it at once. With the daemon stopped,
  the CLI edits the saved block list, which the daemon loads when it starts.
- **Dashboard (aegis-full):** Firewall page → unblock.

An IP that reached a permanent ban stays marked in the strike history, so its next block is permanent
again. If it is a genuine false positive, whitelist it as well.

### Whitelisting

```bash
sudo aegis whitelist add 203.0.113.7         # or a CIDR; edits /etc/aegis/aegis.toml
sudo systemctl restart aegis                 # the daemon reads the config at start
```

On restart the daemon also drops whitelisted IPs from the restored block list. For a crawler or a service
that you cannot whitelist by IP, raise the relevant `[reputation.weights]` or `[web]` thresholds, or
change its `[response.overrides]` action to `alert`.

---

## Configuration reference

The annotated default config, [aegis.toml](aegis.toml), documents every option. Below are the keys you
are most likely to change. Run `sudo aegis check` after editing and `sudo systemctl restart aegis` to
apply.

### General and modules

| Key | Default | Meaning |
|-----|---------|---------|
| `[general] modules` | `network, process, file_integrity, auth, web, threat_intel` | modules to run (each also needs its own `enabled`) |
| `[general] data_dir` | `~/.aegis` | state directory |
| `[general] dedup_ttl` | `1h` | suppress identical detections for this long (`0s` disables) |
| `[general.scan_intervals]` | auth 2, web 2, network 15, process 15, threat_intel 30, anomaly 60, default 60 | seconds between scans |
| `[auth] journald` | `auto` | read sshd from journald (`auto`/`on`/`off`) |
| `[auth] brute_force_threshold` / `brute_force_window` | 5 / 300 s | fast brute force |
| `[auth] trust_successful_logins_days` | 30 | trust IPs you logged in from (0 disables) |
| `[web] access_log_paths` | `/var/log/nginx/access.log` | nginx logs to read |
| `[web] ddos_threshold` | 200 | requests per IP per minute; per-path rules in `[[web.endpoint_thresholds]]` |
| `[web] detect_sqli` / `detect_path_traversal` / `detect_scanners` / `detect_sensitive_files` | true | web detectors |
| `[web] scanner_agents` | nikto, sqlmap, nmap, masscan, zgrab, gobuster, dirbuster, wfuzz, nuclei, httpx | scanner User-Agents |
| `[process] protect_user_sessions` | true | never kill a login user's process under an interactive session |
| `[process] benign_exec_patterns` | go-build, cargo, pytest, ... in `/tmp` | verified build artefacts are info-only |
| `[network] new_outbound_ignore_processes` | browsers, IDEs, chat apps, docker, ... | no "new destination" events for these system binaries |
| `[threat_intel] update_interval` | `6h` | feed refresh; feeds under `[threat_intel.feeds.<name>]` with `url`, `enabled`, `weight` |
| `[nginx_audit] enabled` / `interval_secs` / `remind_after_hours` | true / 3600 / 24 | nginx config audit |

### Response

| Key | Default | Meaning |
|-----|---------|---------|
| `[response] enabled` | true | take actions at all |
| `dry_run` | false | log intended actions only |
| `firewall_backend` | `auto` | see [backends](#firewall-backends-firewall_backend) |
| `default_block_duration` | `24h` | automatic block length |
| `whitelist` | loopback + RFC 1918 | never blocked |
| `repeat_offender_threshold` / `repeat_offender_window` | 3 / `30d` | strikes to a permanent ban (0 disables) |
| `zero_tolerance_threats` | `["reverse_shell"]` | permanent on first hit |
| `max_blocks_per_minute` | 100 | block rate limit |
| `inbound_never_block` | Cloudflare ranges | never auto-blocked for inbound threats; set `[]` if no site is behind Cloudflare |
| `verified_crawler_domains` | Google, Bing, Apple, Yahoo, Yandex, Baidu PTR suffixes | crawler exemption after DNS verification |
| `well_known_destinations` | built-in list | outbound safety pin (leave unset) |
| `preemptive_feed_block` / `preemptive_min_weight` | true / 90 | nftset: drop feed CIDRs |
| `port_scan_kernel_detect` / `port_scan_distinct_ports` / `port_scan_kernel_action` | true / 15 / `alert` | nftset kernel port-scan detection |
| `desktop_notifications` | true | desktop popups to logged-in administrators (sudo/admin/wheel): kills and health problems (expired Cloudflare token, unprotected nginx site), plus their "resolved" notice |
| `desktop_notify_blocks` | false | also a popup for every automatic block (a public server blocks ~100 IPs a day) |
| `desktop_notify_users` | `[]` | who gets popups; empty = administrators. Alerts show IPs and process names, so other users never see them |
| `[response.overrides]` | see [Actions](#actions) | action per threat type |
| `[response.nginx_blocklist]` | `enabled = false` | [nginx enforcement](#3-enforce-blocks-in-nginx-responsenginx_blocklist) |
| `[response.geoip]` | `enabled = false` | country blocking (MaxMind GeoLite2 database required) |
| `[reputation]` | enabled, threshold 100, half-life 60 min | [reputation engine](#reputation-engine); weights in `[reputation.weights]` |

### Integrations

| Section | Default | Meaning |
|---------|---------|---------|
| `[cloudflare]` | `enabled = false`, `list_name = "aegis_blocklist"`, `max_items = 9000`, `interval_secs = 60`, `manage_rules = true`, `rule_action = "block"` | [edge blocking](#5-block-at-cloudflares-edge-optional); accounts in `[[cloudflare.accounts]]` at the end of the file |
| `[abuseipdb]` | `enabled = false` | [reporting](#abuseipdb-reporting-opt-in) |
| `[alerting]`, `[alerting.email]`, `.webhook`, `.slack`, `.telegram` | terminal + JSONL on, rest off | [alerting](#alerting) |
| `[dashboard]` | enabled, `127.0.0.1:9443` | [dashboard](#web-dashboard) (aegis-full only) |

---

## Alerting

Every event is printed to the journal and appended to `threats.jsonl`. Alerts go to the channels you
enable, each with its own `min_severity` (default `high`):

| Channel | Config | Notes |
|---------|--------|-------|
| Desktop | `[response] desktop_notifications` | kills, health problems and High/Critical integrity findings, via `notify-send` into administrators' sessions; test with `sudo aegis notify-test` (it says why if nothing arrives) |
| Dashboard banner | always (aegis-full) | a red banner on every page while an integration is failing, e.g. "Cloudflare token not working" |
| Email | `[alerting.email]` | SMTP over TLS, HTML body, per-threat-type `cooldown` (5 m). Run `sudo aegis init-mail` to store credentials in `/etc/aegis/mail.env` instead of the config (env `AEGIS_SMTP_PASSWORD` or `SMTP_PASSWORD` also work). |
| Webhook | `[alerting.webhook] url` | POSTs the threat event as JSON |
| Slack | `[alerting.slack] webhook_url` | incoming webhook |
| Telegram | `[alerting.telegram] bot_token`, `chat_id` | token can come from `AEGIS_TELEGRAM_BOT_TOKEN` |

Each line of `threats.jsonl` is one event (shown wrapped, with most `details` omitted):

```json
{"id":"20261220142201123-0042","threat_type":"brute_force","severity":"high","source_module":"auth",
 "description":"SSH brute force detected: 7 failed attempts from 203.0.113.42 within 300s",
 "source_ip":"203.0.113.42","target":"sshd","details":{"pattern":"burst","failed_count":"7"},
 "timestamp":"2026-12-20T14:22:01.123456Z","auto_responded":true}
```

---

## Web dashboard

Included in the `aegis-full` package (or build with `--features web-dashboard`). It is configured in
`[dashboard]` and served over plain HTTP at `http://127.0.0.1:9443` by default.

- **Bound to localhost (default):** no login. To reach it from elsewhere, use an SSH tunnel
  (`ssh -L 9443:127.0.0.1:9443 you@server`).
- **Bound to another address:** token auth is enforced. The token is in `/etc/aegis/api.token`, and
  `http://<host>:9443/?token=<token>` sets a session cookie. The connection is not encrypted, so put a
  TLS proxy in front if you expose it.

Pages: **Dashboard** (live feed over WebSocket), **Threats**, **Firewall** (blocks, strikes, manual
block/unblock, whitelist), **Status** (modules, storage use and cleanup), **Config** (view, edit and
validate; secrets redacted), **Logs**, **Web rules** (per-endpoint DDoS thresholds, with suggestions from
your logs) and **Defense** (AbuseIPDB toggle, kernel set sizes, reputation leaderboard, strike stats).
A PDF report can be downloaded. Config writes require same-origin requests with a loopback `Host`
(against DNS rebinding) and are written atomically with mode 0600.

---

## AbuseIPDB reporting (opt-in)

Off by default: Aegis sends nothing to AbuseIPDB until you set `[abuseipdb] enabled = true` and an
`api_key` (the env var `AEGIS_ABUSEIPDB_KEY` takes precedence), or flip the toggle on the dashboard's
Defense page.

- Only public, non-whitelisted IPs whose firewall block was actually installed are reported
  (`report_on_block_only = true`), at `min_severity` (high) or above.
- Only attacks seen directly on this host are reported (`report_threat_types`): brute force, SSH protocol
  probes, scanner/sensitive-file probes, traversal, SQLi, web DDoS, honeypot, reputation blocks. Never
  reported: SYN-only port scans and floods (the source can be spoofed), feed matches, Tor, outbound detections.
- The comment is sanitized: the threat type plus the attacker's request path (max 120 characters). Your
  hostnames, vhosts, local paths and IPs are stripped.
- 15 min per-IP cooldown, at most `daily_limit` (1000) reports per UTC day.

---

## Footprint

Measured on one host (the maintainer's home server: about 20 nginx sites behind Cloudflare Tunnel,
Docker), running v4.0.2, 37 minutes after start:

| Metric | Value |
|--------|-------|
| Resident memory (RSS) | ≈ 37 MB |
| systemd cgroup memory | ≈ 54 MB (peak 62 MB) |
| CPU | ≈ 0.6 % of one core |
| Binary | one 16.5 MB file |

Your numbers depend on log volume, the number of tracked IPs and which modules you enable. Memory is
bounded: in-memory threats are capped, and the reputation table holds at most `max_tracked_ips`
(100,000) entries.

---

## Files and state

Under `data_dir` (`/root/.aegis` for the service):

| File | Content |
|------|---------|
| `threats.jsonl` (+ `.1`–`.3`) | every recorded threat event; rotated at 10 MB, 3 old files kept |
| `block_list.json` | active blocks with reason and expiry (restored on start) |
| `strike_history.json` | per-IP block history for repeat-offender escalation |
| `reputation.json` | per-IP reputation scores |
| `trusted_ips.json` | IPs trusted after a successful SSH login |
| `seen_fingerprints.json` | deduplication cache |
| `feeds/` | downloaded threat-intel feeds |
| `fi_smart.json` | smart file integrity baseline: metadata and SHA-256 of watched files, account summary (no password hashes), 0600 |
| `baseline.json` | classic file integrity baseline (classic mode only) |
| `beacon_history.json`, `beacon_tracks.json`, `outbound_baseline.json` | network module state |
| `abuseipdb_state.json`, `email_cooldowns.json` | reporter and email rate-limit state |
| `state.json`, `cursors.json`, `asn_cache.json`, ... | engine snapshot, log read offsets, caches |

The threat log is capped at 40 MB (10 MB plus 3 rotations), and the feeds and other state files add a
few MB. The dashboard's Status page shows per-file sizes and can purge rotated logs and the dedup cache.

---

## Service hardening

[aegis.service](aegis.service) runs `aegis watch --foreground` as root with systemd restrictions:

```ini
NoNewPrivileges=yes
ProtectSystem=strict                       # the whole file system is read-only ...
ReadWritePaths=/root/.aegis /etc/aegis     # ... except Aegis's own state and config
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
AmbientCapabilities=CAP_NET_ADMIN CAP_DAC_READ_SEARCH CAP_KILL CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID
                                           # SETUID/SETGID: hand desktop alerts to your session (setpriv)
Restart=on-failure                         # at most 5 restarts in 300 s
TimeoutStopSec=30
```

Other design choices:

- External commands (`nft`, `iptables`, `systemctl`, `journalctl`) are run with explicit argument lists,
  never through a shell. IPs are parsed and validated before use.
- The nginx reload command and the blocklist path are checked against fixed allowlists, so whoever can
  edit the config cannot make the root daemon run arbitrary commands through them.
- The dashboard is off unless you install `aegis-full`, binds to localhost by default, redacts secrets
  and guards config writes (same-origin, loopback `Host`).
- `sshd` journal entries are only trusted when they come from a root process (`_UID=0`), so a user
  cannot forge log lines to get someone blocked.
- Test builds never send notifications or run firewall commands.

---

## Building from source

Requires a recent stable Rust toolchain (CI uses the latest stable) on Linux.

```bash
git clone https://github.com/ChristosG/aegis.git
cd aegis
cargo build --release                              # = package "aegis"
cargo build --release --features web-dashboard     # = package "aegis-full"
sudo ./target/release/aegis init                   # installs it to /usr/local/bin and the unit
sudo systemctl enable --now aegis
```

| Feature | Adds | In packages |
|---------|------|-------------|
| `web-dashboard` | axum dashboard and API | `aegis-full` |
| `server` | gRPC fleet aggregation server (`aegis server`) | no |
| `ebpf`, `tls-fingerprint`, `yara` | experimental modules | no |

Tests and lint, as CI runs them:

```bash
cargo test
cargo test --features web-dashboard
cargo fmt --check
cargo clippy -- -D warnings
cargo clippy --features web-dashboard -- -D warnings
```

Releases are cut by pushing a `v*` tag. [.github/workflows/release.yml](.github/workflows/release.yml)
builds tarballs and `.deb`s (cli and full, amd64 and arm64), publishes a GitHub release with
`SHA256SUMS`, and updates the signed APT repository on the `gh-pages` branch with reprepro.

---

## Architecture

```
 modules (one tokio task each) ──events──> engine
                                             │  dedup (dedup_ttl), reputation scoring, trusted-IP check
                                             ▼
                                         response engine
                                             │  whitelist → never-block → protected networks →
                                             │  direction-aware safety pin / verified crawler →
                                             │  rate limit → strikes / zero tolerance → firewall
                                             ▼
                                         shared state (block list, strikes) ──> block_list.json
                                             │
               ┌─────────────────────────────┼──────────────────────────────┐
               ▼                             ▼                              ▼
     nginx map sync (10 s)        Cloudflare sync (interval_secs)     alerts, threats.jsonl,
                                                                     AbuseIPDB, dashboard
```

- `src/modules/*`: detection. Each implements `ScanModule` (`scan()`, optionally a native `watch()`).
- `src/core/`: engine, reputation, state, scheduler.
- `src/response/`: firewall backends (`nftset.rs`, `iptables.rs`, ...), `nginx_blocklist.rs`,
  `cloudflare.rs`, `crawler.rs`.
- `src/alerting/`, `src/web/`, `src/config/` (schema, validation, `config-upgrade` migrations).
- Background: [docs/specs/2026-12-20-hyper-defense.md](docs/specs/2026-12-20-hyper-defense.md) (4.x) and
  [docs/specs/2026-04-05-aegis-v2-design.md](docs/specs/2026-04-05-aegis-v2-design.md) (safety pin, zero tolerance).

---

## Contributing

Issues and pull requests are welcome, particularly:

- false-positive reports with the (anonymized) log lines that caused them;
- log formats beyond nginx (Apache, Caddy, HAProxy);
- packaging for other distributions.

Before a PR: `cargo fmt`, then `cargo clippy -- -D warnings` and `cargo test`, each with and without
`--features web-dashboard`. Use documentation IP ranges (RFC 5737 / RFC 3849) in tests and fixtures.

---

## License

MIT (as declared in `Cargo.toml`).
