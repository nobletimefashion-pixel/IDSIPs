# SentinelNet — AI Network Intrusion Detection & SOAR

SentinelNet is a self-hosted AI-NIDS/IPS dashboard. It captures network traffic
with **TShark**, scores flows with a trained **Random Forest** model, raises
incidents, and can isolate a client or block a website. Everything runs locally
and is viewed in a desktop window or a browser tab.

> **Network contacts are not verified visits.** HTTPS hides the URL path, so the
> dashboard only ever shows **domain names** (DNS query name, TLS SNI, HTTP Host).
> Verified visits require the optional browser extension.

---

## Features

- **Live capture** (TShark) or **pcap replay**, plus a synthetic **demo mode**.
- **ML detection** — Random Forest (77 features, 15 classes) with a bundled model.
- **Policy engine** — log / awaiting-approval / auto-isolate tiers, per-host risk,
  isolation with TTL and automatic release.
- **Domain blocking** — DNS sinkhole (primary) with a dynamic IP-block fallback,
  subdomain-aware, per-client or global, dry-run safe.
- **Manual isolation** — cut one client off (gateway and whitelist are protected).
- **Dashboard** — Traffic, Users, Reports, Simulation, Active Directory, Settings,
  light + "hacker" themes, responsive down to mobile widths.
- **Safe simulation** — self-cleaning attack scenarios (RFC 5737 TEST-NET-1 only).

---

## Requirements

- **Python 3.10+** (3.14 is used in CI)
- **TShark** (Wireshark) for live capture
- **Suricata** (optional) for signature alerts
- ~500 MB free disk for the model files

Python packages (see `requirements.txt`): `fastapi`, `uvicorn`, `pydantic`,
`PyYAML`, `joblib`, `scikit-learn`, `pandas`, `numpy`, `pywebview`, `pytest`,
`httpx` (+ `ldap3` for Active Directory).

---

## Quick start — Linux

```bash
# 1. create the virtual environment
python3 -m venv .venv

# 2. install dependencies
.venv/bin/pip install -r requirements.txt

# 3. allow live capture (one time, then log out and back in)
sudo usermod -aG wireshark $USER
#    or, without re-login:
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap

# 4. run it
.venv/bin/python run.py                 # native window (falls back to browser)
.venv/bin/python run.py --browser       # open in a browser tab
.venv/bin/python run.py --demo          # synthetic traffic, no capture needed
```

The dashboard is at **http://127.0.0.1:8080** (override with `--port`).

> If the native window dies with a GPU/GBM error (common on VMs and headless
> boxes), force software rendering:
> ```bash
> LIBGL_ALWAYS_SOFTWARE=1 .venv/bin/python run.py
> ```

---

## Quick start — Windows

```bat
:: 1. create the virtual environment
py -m venv .venv

:: 2. install dependencies
.venv\Scripts\pip install -r requirements.txt

:: 3. run (the launcher runs the bootstrapper, which installs TShark/Suricata
::    if they are missing and then starts the dashboard)
run_windows.bat
```

Or run the bootstrapper / app directly:

```bat
.venv\Scripts\python bootstrap.py
.venv\Scripts\python run.py
```

For the **admin PC hosts the hotspot** topology (Windows ICS / Mobile Hotspot),
run the helper that picks the capture adapter and writes the ICS subnet:

```powershell
powershell -ExecutionPolicy Bypass -File setup_windows.ps1
```

> **Npcap** is required for capture on Windows. The bootstrapper installs it, or
> install it manually from <https://npcap.com/>. Run the app from an elevated
> shell if capture is refused.

---

## Configuration

All settings live in `config.yaml` (a documented template is in
`config.examples/`). The most important keys:

```yaml
capture:
  interface: auto            # auto picks a real NIC via `tshark -D`
  monitored_subnet: 192.168.137.0/24
response:
  adapter: noop              # noop | linux_nft | windows_firewall
  dry_run: true              # keep true until you want real enforcement
  whitelist: [10.0.0.1, 10.0.0.2]
domain_block:
  enabled: false             # DNS sinkhole + dynamic IP block
  dns_listen: auto
  upstream: 1.1.1.1
  block_dot_doh: true
model:
  type: random_forest
  path: models/random_forest.pkl
```

`response.dry_run` stays `true` by default: nothing is ever blocked until you
change it. The gateway address and every `response.whitelist` entry can never be
isolated or domain-blocked.

---

## Models

The trained model is stored with **Git LFS**:

- `models/random_forest.pkl` (~172 MB) — required
- `models/label_encoder.pkl` — required (auto-discovered next to the model)
- `models/model_meta.json`, `models/model_spec.json` — feature/class metadata

If you clone without LFS (`git clone` without `git lfs install`), fetch them with:

```bash
git lfs install
git lfs pull
```

`models/isolation_forest_model.pkl` and the `X_test.csv` / `y_test.csv` datasets
are **not** shipped (large, optional). They are only needed if you switch
`model.type` to `isolation_forest` or re-train.

---

## Verification

```bash
# run the test suite
.venv/bin/python -m pytest tests/ -q

# safe, self-cleaning attack simulation (never touches a real firewall)
.venv/bin/python simulate.py run
.venv/bin/python simulate.py cleanup
```

## Bootstrapper

`bootstrap.py` prepares the environment (preflight → config → dependencies →
assets → sensors → database → model) and then launches the dashboard.

```bash
.venv/bin/python bootstrap.py                 # setup + launch (splash window)
.venv/bin/python bootstrap.py --console       # text mode
.venv/bin/python bootstrap.py --setup-only    # prepare, do not launch
.venv/bin/python bootstrap.py --json          # machine-readable report
.venv/bin/python bootstrap.py --force         # ignore the cache, re-verify all
.venv/bin/python bootstrap.py --skip-checks   # skip native-import / capture probes
```

- **Fast warm start** — the resolved inputs are fingerprinted into
  `.sentinelnet/setup-state.json`. When nothing changed, the next launch skips
  every phase and goes straight to the app (~10 s cold → <1 s warm).
- **Preflight probes** — imports `numpy`/`scikit-learn` and runs `tshark -D`, so
  a broken interpreter or missing capture permission is reported up front with
  the exact fix instead of crashing later.
- **Model pre-warm** — the 172 MB model is loaded during setup (with progress),
  so the window does not freeze after the splash closes; staleness and sklearn
  version mismatches are flagged.
- **Resilient downloads** — asset fetches run concurrently and retry with
  backoff, resuming a partial `.part` file.
- **Logs** — every step is appended to `.sentinelnet/bootstrap.log`.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ImportError: libscipy_openblas64_*.so` | You are using a broken interpreter/user-site numpy. Use the venv: `.venv/bin/python run.py` (Windows: `.venv\Scripts\python`). |
| `tshark cannot capture - add the user to the wireshark group` | `sudo usermod -aG wireshark $USER` then re-login, or `sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/dumpcap`. |
| Native window crashes with `GBM buffer` / `Failed to detect any valid GPUs` | `LIBGL_ALWAYS_SOFTWARE=1 .venv/bin/python run.py`, or use `--browser`. |
| `GTK cannot be loaded` / `No module named 'gi'` | Harmless — pywebview falls back to Qt. Install `python3-gi gir1.2-webkit2-4.1` for the GTK backend. |
| Port 53 already in use (domain blocking) | Windows ICS/Mobile Hotspot runs its own DNS proxy. Stop the hotspot first, or set `domain_block.dns_listen` to another local IP. |
| Browser using DoH/QUIC bypasses blocking | Disable Secure DNS in the browser, and set `domain_block.block_dot_doh: true` with `dry_run: false`. |

---

## Project layout

```
run.py                  entry point (native window / browser / demo / pcap / live)
bootstrap.py            dependency + tool installer and preflight checks
simulate.py             safe attack simulation and cleanup
config.yaml             runtime configuration
backend/
  main.py               FastAPI app and REST API
  pipeline.py           capture -> flows -> model -> policy -> response
  db.py                 SQLite schema and queries
  domains.py            network-contact domains, eTLD+1, background classification
  policy.py             risk tiers, isolation, related domains
  health.py             per-component health
  sensors/              TShark capture and Suricata tailer
  response/             firewall adapters + DNS sinkhole
  detector/             model loading and inference
static/                 dashboard (index.html, app.js, app.css)
browser-extension/      optional verified-visit extension
models/                 model files (Git LFS)
data/suricata/rules/    Suricata rules
tests/                  pytest suite
docs/                   cross-OS topology notes
INTEGRATION.txt         detailed integration guide
```

---

## License

See the repository license. Suricata rules under `data/suricata/rules/` retain
their original licenses.