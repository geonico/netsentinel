# NetSentinel

A clickable prototype of a network change & configuration management tool:
device inventory, config backup with version diffs, policy compliance, and
subnet discovery. Everything runs on generated sample data held in memory;
nothing touches a real network.

## Install & run (on the target computer)

Needs Python 3.9+ and internet access for the first install (FastAPI + Uvicorn).
Everything installs into a private `.venv` folder inside this directory.

**Linux / macOS**
```bash
./install.sh        # Debian/Ubuntu may first need: sudo apt install python3-venv
./run.sh            # HOST=0.0.0.0 PORT=9000 ./run.sh to listen elsewhere
```

**Windows**
```bat
install.bat
run.bat
```

**Docker**
```bash
docker build -t netsentinel .
docker run -p 8000:8000 netsentinel
```

Open http://127.0.0.1:8000. API docs are at http://127.0.0.1:8000/docs.
To uninstall, delete this folder.

## Record a demo video

After installing, record a narrated ~2-minute walkthrough (captions + visible cursor):

```bash
demo/record_demo.sh                 # Windows: demo\record_demo.bat
demo/record_demo.sh --speed 1.3     # slower pacing; --headed to watch it run
```

The first run installs Playwright and a Chromium build into `.venv` (about 150 MB download).
It starts the app if it isn't already running and writes `demo/netsentinel-demo.webm`
(plus an `.mp4` if ffmpeg is installed). On a minimal Linux server Chromium may need
system libraries once: `sudo .venv/bin/python -m playwright install-deps chromium`.

## What's in it

| Page | What you can do |
|---|---|
| Dashboard | Device health, compliance score, violations by severity, recent config changes |
| Inventory | Filter 15 Cisco / Arista / Juniper devices across 4 sites |
| Device | Config history with A/B version diff or full-config view, per-rule compliance with suggested fixes, "Back up now" |
| Compliance | 8 policy rules with pass rates, open-violation list by severity |
| Discovery | Sweep a CIDR (try `10.10.0.0/24`), see managed / new / ping-only hosts, add new ones to inventory |

## Layout

```
app/configs.py     renders IOS / EOS / Junos style configs from an option state
app/compliance.py  regex policy rules (require / forbid) per vendor family
app/store.py       in-memory inventory, config history, diff, simulated discovery
app/main.py        FastAPI routes (/api/...) + static file serving
static/            single-page UI (vanilla JS, hash routing)
demo/              Playwright script that records the demo video
```

## Going from prototype to real

- Replace `Store.backup` with Netmiko/NAPALM pulls over SSH, and persist versions (SQLite/Postgres).
- Replace `Store.scan` with a real ICMP sweep + SNMP `sysDescr`/`sysObjectID` probe (e.g. pysnmp).
- Load rules from YAML so policy owners can edit them without code changes.
- Add a scheduler (APScheduler) for nightly backups and compliance runs.
