# Good morning, Chris: Aegis v4.0.0 "Hyper Defense"

**Status: released.** PR #2 merged into `main` and tagged `v4.0.0`. GitHub Actions passed: CI 5/5 jobs, Release 11/11 jobs
(amd64 + arm64 `.deb` and tarballs). The apt repo at christosg.github.io/aegis serves `aegis` / `aegis-full` **4.0.0-1**.
I downloaded the published amd64 `.deb`, unpacked it without installing, and ran its binary (`aegis 4.0.0`): it migrates a copy
of your live config correctly.
**Design spec:** `docs/specs/2026-12-20-hyper-defense.md` · **Changelog:** `CHANGELOG.md`

## TL;DR

- v3 was doing real work: about 2,000 attacker IPs blocked in 67 days. But it had three serious blind spots and two kinds of self-harm:
  1. **It was blind to SSH.** sshd logs only to journald, so there were 0 SSH detections, while 273 IPs attacked port 2222. Fixed.
  2. **The "safety pin" let attackers through**, for example Google Cloud scanners (only 61 of 135 were blocked). Fixed: the pin is now direction-aware, and crawlers are verified by DNS.
  3. **Orphan iptables rules reached 6,161** before your Nov 3 reboot. Fixed: a new kernel set backend with built-in expiry.
  4. It **killed your own `go test` binaries about 114 times** and hit vllm and Claude shells. Fixed: owner protection.
  5. It **blocked real users** of your `/console` app and a security.txt fetcher. Fixed: a reputation engine and status-aware probe matching.
- **All numbers come from replaying your real logs**, not guesses:
  - nginx week: **85 scanners blocked, 0 of 41 legitimate clients, 0 of 10 `/console` users.**
  - SSH, 70 days: the attack is a distributed botnet (1–2 tries per IP), which is a different problem. See decision 1 below.
- The new kernel firewall was tested **on a real kernel** in throwaway containers: block, unblock, timeouts, feed drops, Docker-published ports, port-scan detection.

## What you need to do (about 15 minutes)

1. **Install:** `sudo apt update && sudo apt install --only-upgrade aegis-full`
   The postinst runs `aegis config-upgrade`, which backs up your config and prints every change. I dry-ran it on a *copy* of your
   `/etc/aegis/aegis.toml`. Changes:
   - `c2_beacon`, `scanner_probe`, `syn_flood`, `port_scan`: block → alert (blocking now goes through the reputation engine or verified evidence)
   - `firewall_backend`: iptables → auto (nftset; your old `AEGIS_BLOCK` rules migrate automatically)
   - `suspicious_binary = kill` is **kept** (now with build-artifact and session protection)
   - 15 new keys/sections are added. Your whitelist, tokens and secrets are untouched. A second run changes nothing.
   - The result validates with `aegis check`. A backup is written next to the file as `aegis.toml.bak-YYYYMMDDHHMMSS`.
2. **Check it's healthy:**
   ```
   sudo systemctl status aegis
   sudo nft list table inet aegis_hd | head -40     # sets: block4/6, feed4/6, allow4/6, probe4/6
   sudo journalctl -u aegis --since "10 min ago" | grep -iE "nftset|journald|migrat|reputation"
   ```
   Then open the dashboard's **Defense** page for live kernel set sizes, the reputation leaderboard and the AbuseIPDB toggle (off by default).
3. **SSH (you were right).** You reach SSH through cloudflared (`ssh://localhost:2222`), so password authentication isn't needed.
   After confirming you can still log in with your key through the tunnel, set `PasswordAuthentication no` in `/etc/ssh/sshd_config`,
   then `sudo systemctl reload ssh`. Even better, if nothing else needs it: stop exposing 2222 publicly (router/firewall), since the tunnel connects locally.
4. **Close exposed Docker ports.** Postgres is published on `0.0.0.0:5432` and `0.0.0.0:5431`, plus 8080, 3001 and 58008. Aegis now
   guards Docker DNAT traffic in the kernel, but a database reachable from the internet is still a risk. Bind them to
   `127.0.0.1:` in your compose files, or close the router forwards, unless something external genuinely needs them.
5. **Cloudflare-proxied sites (themis, nomotax, ...).** For these, nginx sees the real attacker IP but packets come from
   Cloudflare, so kernel blocks can't touch them. v4 can mirror every block into nginx (it returns 444 to blocked IPs):
   - in `/etc/aegis/aegis.toml`: `[response.nginx_blocklist] enabled = true`
   - nginx `http {}`: `include /etc/aegis/nginx-blocklist.conf;`
   - each proxied `server {}`: `if ($aegis_blocked) { return 444; }`
   - `sudo nginx -t && sudo systemctl reload nginx && sudo systemctl restart aegis`

   I tested this against the real nginx binary on a spare port: syntax check plus a functional 444. It is opt-in because it edits your nginx setup.
6. *(Optional)* Add `$host` to your nginx `log_format` so alerts show which vhost was hit (Aegis auto-detects it as a trailing field).
7. *(Housekeeping)* `/etc/systemd/system/aegis.service` is a local copy that overrides the packaged unit, so package
   updates to the unit never apply. It's compatible with v4 today. To track the packaged one instead:
   `sudo rm /etc/systemd/system/aegis.service && sudo systemctl daemon-reload && sudo systemctl restart aegis`
   (check first with `diff /etc/systemd/system/aegis.service /lib/systemd/system/aegis.service`).
8. *(Optional)* Enable Telegram alerts (`[alerting.telegram]`). All alerting is currently disabled, so you only see desktop notifications.

## Decisions I made (say if you disagree)

1. **SSH botnet strategy.** 272 public IPs tried SSH, but almost all made only 1–2 attempts. Per-IP thresholds can't
   catch that, and the reputation score decays before the second try. On *your* host, any public-IP attempt
   at root or a non-existent user is a strong signal, because you only log in through the tunnel. If you want each one blocked,
   add this to your config:
   ```toml
   [reputation.weights]
   ssh_invalid_user = 100
   ```
   That would block about 271 of the 272 IPs. I left the shipped default at 50, because other users of the apt package may SSH directly.
   (The real fix is item 3 above: with password auth off and 2222 closed, these attempts become harmless noise.)
2. **Zero-tolerance list.** `sensitive_file_probe` (`/.env`, `/.git/config`, ...) gets a normal 24h block, *not* a permaban.
   A malicious web page can make a visitor's browser request your `/.env` cross-site, and a permaban would hit an innocent
   person. `path_traversal` and `sqli_attempt` are still zero-tolerance, as you designed in v2. They have the same theoretical
   cross-site exposure; tell me if you want them as timed blocks too.
3. **Spoofable evidence never blocks.** SYN-only port scans, SYN-flood "sources" and half-open connections can be forged
   from any address, including Cloudflare's or Google's. They now alert only and never add reputation.
4. **Google discovery.** Googlebot, Bingbot and similar are exempt only after reverse-and-forward DNS confirms them (`*.googlebot.com`). Google Cloud
   customer VMs that only *claim* to be Googlebot get blocked like anyone else. Your sites stay fully crawlable.
5. **AbuseIPDB** is off by default, as you asked. When enabled, it reports an IP only when Aegis *actually installs a block*,
   and only for allowlisted types (brute force, SSH protocol probes, SQLi, path traversal, sensitive-file probes, web DDoS,
   honeypot hits, reputation blocks). It never reports spoofable types (port scans, SYN floods) or outbound/C2 detections.
6. **Your work is protected.** `go test` binaries in `/tmp/go-build*`, cargo builds, vllm, and processes in your local
   desktop session are not killed. Processes started over SSH get **no** protection (this is checked via the audit session, which survives
   `tmux`/daemonizing). Server runtimes (node, bun, deno) are deliberately *not* trusted as parents.

## About the notifications you got last night

- **06:18, "path traversal":** this was real, and a false positive. A Palo Alto Cortex Xpanse scanner fetched
  `/.well-known/security.txt`, and v3 treated it as a probe. v4 treats `/.well-known/*` as benign.
- **"block 185.156.73.233":** this was **me, not an attack.** That IP is a fixture in Aegis's own unit tests, and
  the test suite was calling the real `notify-send` (the IP is a real bad actor, which is why you found it on Google). I checked:
  it appears in none of your nginx, auth or Aegis logs. Fixed in two ways: test builds can no longer send desktop
  notifications or run firewall commands, and every fixture now uses RFC 5737 documentation IPs (203.0.113.x).

## Evidence and verification

| Check | Result |
|---|---|
| Unit + integration tests | 589 passed (web-dashboard build), 582 (CLI build), 0 failed |
| `cargo fmt`, `clippy -D warnings` (both feature sets) | clean |
| `cargo audit` (CI) | passes. yara-x 0.12 → 1.25 removed 32 wasmtime advisories plus rsa/crypto-bigint; one documented ignore (lopdf: PDF *parsing* bug, Aegis only writes PDFs) |
| nftset on a real kernel (netns) | load/reload, timed block, v6 block, idempotent unblock, feed resync, HTTP blocked/unblocked, 26-port scan detected |
| nginx geo blocklist | `nginx -t` OK; blocked IP gets 444, unblocked gets 200 |
| Config migration on a copy of your real config | valid; idempotent; secrets and whitelist untouched |
| Replay of a week of your nginx logs | 85 blocked; 0/41 legit; 0/10 /console users |
| Replay of 70 days of your sshd journal | the parser handles all 1,867 records; 6 non-root-provenance records dropped; your own IPs never flagged |

The automated security reviews that fired during the night were all addressed in code (commits titled `fix: ...`):
log-injection-proof sshd parsing, journald `_UID=0` provenance, comm/exe spoofing, DNS rebinding and CSRF on dashboard
writes, secret redaction, 0600 atomic config writes, a fixed allowlist for the nginx reload command, spoof-safe port scans,
remote-session detection that survives daemonizing, and cross-site-triggerable permabans.

## Deferred (next round)

- **Cloudflare edge blocking via API.** This would block attackers at Cloudflare for proxied sites, instead of nginx 444.
  It needs an API token with Firewall edit rights, so it's your call.
- An eBPF-based exec/connect monitor (the current process module polls /proc).
- A YARA scanning module: the dependency is upgraded, but the module doesn't call it yet.
