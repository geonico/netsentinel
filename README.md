# NetSentinel

Network configuration, compliance and firewall policy management, modelled on
the NetMRI concept. NetSentinel logs in to your routers, switches and firewalls
over SSH (read-only), keeps every version of their running configs, shows what
changed, checks configs against security policy, and audits firewall rulebases.

| Feature | What it does |
|---|---|
| Inventory | Add devices by hand or from discovery; assign a site, role and credential profile |
| Config backup | Pulls the running config over SSH on demand and nightly; stores a new version only when it changes |
| Change history | Line-by-line diff between any two versions, with an automatic change summary |
| Compliance | 8 rules (Telnet, SNMP communities, SSH v2, TACACS+, NTP, syslog, password encryption, banner) with vendor-specific fixes |
| Firewall audit | Parses PAN-OS, FortiOS, ASA and SRX policies; 12 checks: any-any, risky services from the internet, shadowed, redundant, unused, expired, disabled and undocumented rules, missing logging, missing cleanup rule; CSV export |
| Discovery | Ping/TCP sweep of a subnet, SNMP v2c and SSH banner identification, one-click onboarding |
| Security | Sign-in required; passwords hashed (PBKDF2); device credentials encrypted at rest (Fernet); same-origin checks |

Supported platforms: Cisco IOS / IOS-XE, Cisco ASA, Arista EOS, Juniper Junos (incl. SRX),
Palo Alto PAN-OS, Fortinet FortiOS.

## Install & run

Needs Python 3.9+ and internet access for the first install. Everything installs
into a private `.venv` folder inside this directory.

**Linux / macOS**
```bash
./install.sh          # Debian/Ubuntu may first need: sudo apt install python3-venv
./run.sh              # real mode: empty inventory
./run.sh --demo       # demo mode: a simulated 18-device network (separate data-demo/ folder)
```

**Windows:** `install.bat`, then `run.bat` or `run.bat --demo`.

**Docker**
```bash
docker build -t netsentinel .
docker run -d -p 8000:8000 -v netsentinel-data:/data --name netsentinel netsentinel
docker logs netsentinel        # shows the first admin password
```

Open http://127.0.0.1:8000. On first start NetSentinel creates the user `admin`,
prints a random password to the console and saves it to
`data/initial-admin-password.txt` (`data-demo/` in demo mode: the two modes have
separate users and passwords). Sign in, change it under **Settings**, then
delete that file. The password is only generated on the very first start.

**Password not working / forgotten?** Reset it (the app can keep running):

```bash
.venv/bin/python -m app.reset_admin           # add --demo for demo mode
# Windows: .venv\Scripts\python -m app.reset_admin
# Docker:  docker exec netsentinel python -m app.reset_admin
```

## First steps (real network)

1. **Settings → Credential profiles → Add profile.** Use a read-only account. Add
   an enable secret for Cisco if needed, and an SNMP v2c community for discovery.
2. **Inventory → Add device** (hostname, management IP, platform, credential), or
   **Discovery → scan a subnet** and click **Add…** on new devices.
3. **Back up now** on a device, or **Back up all**. Failures (timeouts, bad
   passwords, unsupported commands) are shown on the device and under **Activity**.
4. Nightly backups run at 02:00 server time by default (**Settings**).
5. For the firewall audit, set your internet-facing zone/interface names under
   **Settings → Firewall audit**. Put expiry dates in rule descriptions
   (`expires 2026-12-31`) to have expired temporary rules flagged.

## Commands NetSentinel runs

All read-only:

| Platform | Commands |
|---|---|
| IOS / IOS-XE, EOS | `show running-config`, `show version` |
| ASA | `show running-config`, `show version`, `show access-list` (hit counts) |
| Junos / SRX | `show configuration \| display set`, `show version`, `show chassis hardware`, `show security policies hit-count` |
| PAN-OS | `set cli config-output-format set`, `show system info`, `show rule-hit-count …`, `show` (config mode) |
| FortiOS | `get system status`, `show` |

FortiOS hit counts aren't collected, so the unused-rule check is skipped there.

## Configuration

Environment variables (all optional):

| Variable | Default | Purpose |
|---|---|---|
| `HOST`, `PORT` | `127.0.0.1`, `8000` | Listen address (run scripts) |
| `NETSENTINEL_DATA` | `./data` | Database, encryption key, first password |
| `NETSENTINEL_DEMO` | off | Seed and simulate the demo network |
| `NETSENTINEL_SECRET_KEY` | `data/secret.key` | Fernet key for stored credentials (keep it with backups of the database) |
| `NETSENTINEL_ADMIN_PASSWORD` | random | Password for the first `admin` user |
| `NETSENTINEL_SECURE_COOKIES` | off | Set to `1` when serving over HTTPS |
| `NETSENTINEL_SESSION_HOURS` | `12` | Sign-in session lifetime |
| `NETSENTINEL_BACKUP_WORKERS` | `8` | Parallel SSH sessions in "back up all" |

**Back up** the `data/` folder (or the Docker volume). Without `secret.key` the
stored device credentials can't be decrypted and must be re-entered.

**Exposing it beyond localhost:** put it behind a reverse proxy with HTTPS
(nginx, Caddy) and set `NETSENTINEL_SECURE_COOKIES=1`. Run a single worker:
the backup scheduler runs inside the app process.

## Tests

```bash
.venv/bin/python -m unittest discover -s tests -t .
```

The tests cover the policy parsers against realistic excerpts of each vendor's
config, the audit checks, the SNMP codec, and the core workflow in demo mode.

## Record a demo video

```bash
demo/record_demo.sh                 # Windows: demo\record_demo.bat
```

The first run installs Playwright and Chromium into `.venv` (~150 MB). The script
starts the app in demo mode on a throwaway database, signs in, walks through every
page with captions, and writes `demo/netsentinel-demo.webm` (plus `.mp4` if ffmpeg
is installed). On a minimal Linux server Chromium may need system libraries once:
`sudo .venv/bin/python -m playwright install-deps chromium`.

## Layout

```
app/main.py         FastAPI routes, sign-in, security headers
app/core.py         inventory, backups, history/diff, compliance, audit, discovery, users, settings
app/drivers.py      SSH access via Netmiko: configs, facts, hit counters
app/parsers.py      firewall policy parsers (PAN-OS, FortiOS, ASA, SRX)
app/firewall.py     firewall audit checks
app/compliance.py   config compliance rules
app/discovery.py    ping / TCP / SNMP / SSH-banner discovery; app/snmp.py SNMPv2c client
app/db.py           SQLite storage; app/security.py passwords, sessions, encryption
app/scheduler.py    nightly backups
app/demo.py, demo_fw.py, configs.py   demo-mode simulated network
static/             single-page UI (vanilla JS)
tests/              unit tests
```

## Limitations

- Tested against simulated devices and sample configs, not yet against live
  hardware. Expect to adjust commands or parsing for some OS versions.
- PAN-OS: single vsys (`vsys1`), firewall-local policy (not Panorama-pushed rules).
  FortiOS: no multi-VDOM support. ASA: single context.
- Discovery is IPv4 only, up to a /20 per scan; SNMP v2c only.
- All users are administrators.
