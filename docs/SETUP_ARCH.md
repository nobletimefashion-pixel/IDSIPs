# SentinelNet - Arch Linux setup (development machine)

Verified on this machine: **Arch Linux, October 2026**. Every command below was
run here; outputs that matter are quoted. Where something did *not* work it is
called out explicitly.

## 1. System packages

```bash
sudo pacman -S --needed python wireshark-cli
```

Verified:

```
$ pacman -Q python wireshark-cli
python 3.14.7-1
wireshark-cli 4.7.2-1

$ pacman -Qo /usr/bin/tshark
/usr/bin/tshark is owned by wireshark-cli 4.7.2-1
```

`wireshark-cli` provides `tshark` and `dumpcap` (packet capture helper).
On this machine `dumpcap` is:

```
$ stat -c '%U:%G %a' /usr/bin/dumpcap
root:wireshark 754
$ getcap /usr/bin/dumpcap
/usr/bin/dumpcap cap_dac_override,cap_net_admin,cap_net_raw=eip
```

### Capture permissions (required for `--live` and `--pcap`)

The user must be in the `wireshark` group to run `dumpcap` without root.
**This machine's user is not in the group yet** - as-is, listing interfaces
fails:

```
$ tshark -D
tshark: Couldn't run dumpcap in child process: Permission denied
```

Fix (log out and back in afterwards):

```bash
sudo usermod -aG wireshark $USER
newgrp wireshark            # or log out / log in again
tshark -D                   # now lists numbered interfaces, e.g. 1. eth0
```

Then put the right interface name into `config.yaml`:

```yaml
capture:
  interface: eth0            # whatever `tshark -D` printed
  monitored_subnet: 10.0.0.0/24
```

Or leave `interface: auto` - the startup probe picks a real NIC for you
(concrete NIC > `any` > loopback; remote device types like `ciscodump` are
never selected).

### Suricata - NOT packaged in this machine's repos

```
$ pacman -Si suricata
error: package 'suricata' was not found
```

The configured repos (`core`, `extra`, `multilib`) contain no `suricata`
package on this machine, and no `suricata.service` unit exists. Options, in
preference order:

1. **AUR**: `yay -S suricata` (or another AUR helper), then
   `sudo systemctl enable --now suricata`.
2. **Run Suricata on a second VM/container** (Debian/Ubuntu package it) that
   shares the mirror traffic, and point `suricata.eve_path` at a path this
   backend can read (NFS/SMB share or copied file).
3. **Skip Suricata**: run `--demo` or `--pcap`; `/api/health` will report the
   Suricata component as `down` with the reason
   (`eve.json missing: /var/log/suricata/eve.json`) and the sidebar shows it.
   The dashboard must never pretend Suricata is healthy.

If Suricata is installed:

```bash
sudo suricata-update                       # fetch rules
sudo systemctl enable --now suricata
ls -l /var/log/suricata/eve.json           # backend user must be able to read it
grep -n "^af-packet" -A3 /etc/suricata/suricata.yaml   # interface must match capture.interface
```

Add the backend user to the group that owns `eve.json` (often `suricata`):

```bash
sudo usermod -aG suricata $USER
```

## 2. Python environment

```bash
cd sentinelnet
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

`requirements.txt` covers FastAPI/uvicorn/pydantic plus scikit-learn, pandas,
numpy, joblib (model scoring) and pytest/httpx (tests). `ldap3` is installed
for the LDAP directory provider. The venv lives at the project root
(`.venv`); every command below uses `.venv/bin/python`.

## 3. Run it

```bash
python run.py --demo                      # UI + synthetic data, no sensors
python run.py --pcap sample.pcap          # replay a CICIDS2017 pcap through TShark
python run.py --live                      # real TShark + Suricata tailer + model
```

Defaults: binds `127.0.0.1:8080` (`server:` in `config.yaml`), dry-run isolation
(`response.dry_run: true` - keep it on unless you mean it).

Verify:

```bash
curl -s localhost:8080/api/health | python -m json.tool
curl -s 'localhost:8080/api/summary?range=24h'
```

`/api/health` must list `tshark`, `suricata`, `model`, `database` with
`ok|degraded|down` **and a reason** whenever it is not `ok`.

### Model file

Point `model.path` / `model.meta_path` at the trained Random Forest and its
`model_meta.json` (exact ordered feature list + class labels). Without them
the detector reports `down: model file not found: ...` - the dashboard shows
this honestly and never fabricates scores.

## 4. systemd unit (optional, run as your user)

```ini
# ~/.config/systemd/user/sentinelnet.service
[Unit]
Description=SentinelNet AI-NIDS backend
After=network.target

[Service]
WorkingDirectory=/path/to/FYP/sentinelnet
ExecStart=/path/to/FYP/sentinelnet/.venv/bin/python run.py --live
Restart=on-failure

[Install]
WantedBy=default.target
```

```bash
systemctl --user enable --now sentinelnet
```

## 5. Tests

```bash
cd sentinelnet
.venv/bin/python -m pytest tests/ -q
```

Verified here: **195 passed** (aggregator features, detector input
validation, policy tiers/window/whitelist/analyst actions, Suricata tailer
rotation and truncation, full API shape including the WebSocket hello,
settings round-trip, bootstrapper engine, cross-OS discovery, response
adapters + topology honesty, domain/MAC telemetry, simulated-attack harness,
and tshark arg-building/field adaptation).

## 5b. Simulated-attack testing (safe, self-cleaning)

```bash
.venv/bin/python simulate.py run --score 0.9   # drives the real pipeline, then cleans up
.venv/bin/python simulate.py cleanup           # idempotent leftover removal
```

Simulated hosts use RFC 5737 TEST-NET-1 (192.0.2.x), dry-run is forced, and
every run purges its own rows and releases any test isolation. Full guide:
`docs/CROSS_OS_TOPOLOGIES.md` (also available in the dashboard **Simulation**
page and `POST /api/simulate/run` / `POST /api/simulate/cleanup`).

## 6. Where the isolation actually applies

This backend usually runs on a **mirror/SPAN-port monitor**, which is not in
the traffic path - a firewall rule on the monitor does not stop an attacker
reaching a victim. `response.adapter: noop` (default) only logs what it would
do. The `linux_nft` adapter blocks on the host it runs on; use it only when
that host *is* a gateway/router.

The system is honest about this: `response.topology` (auto | passive |
inline) tells the policy where a block actually reaches. A LIVE adapter that
is **not** inline-effective marks every audit row `ADVISORY ONLY` and the
incident broadcasts `inline_effective: false`; the Settings page
("Topology & isolation reach"), the sidebar, `/api/topology` and
`/api/health.components.response` all reflect the true posture. See
`docs/CROSS_OS_TOPOLOGIES.md`.
