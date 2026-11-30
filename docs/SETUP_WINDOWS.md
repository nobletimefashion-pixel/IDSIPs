# SentinelNet - Windows setup (target machine)

> Target instructions. The development machine is Arch Linux, so the Windows
> steps below follow the project brief and upstream vendor docs; they have
> **not** been executed here. Verify paths on the actual host before relying
> on them.

## 1. Capture: Wireshark + Npcap

- Install **Npcap** (https://npcap.com) - it provides the capture driver.
- Install **Wireshark** with Npcap integration; this also installs
  `tshark.exe`.
- List interfaces from an elevated or correctly-permissioned shell:

  ```bat
  tshark -D
  ```

  Output looks like `1. \Device\NPF_{GUID}` - put that exact name in
  `config.yaml` (or leave `interface: auto` and the startup probe picks a
  real NIC; remote device types are never selected):

  ```yaml
  platform: windows
  capture:
    interface: \Device\NPF_{GUID}
    monitored_subnet: 10.0.0.0/24
  ```

## 2. Suricata

- Install Suricata from the official Windows installer (it also requires
  Npcap). The default eve log lands under the install folder, e.g.
  `C:\Program Files\Suricata\log\eve.json`.
- Point the backend at it:

  ```yaml
  suricata:
    eve_path: C:\Program Files\Suricata\log\eve.json
  ```

  Make sure the service account running the backend can read the file
  (grant read to the account, or move/copy eve.json to a readable location).
- Enable the `alert` rules you care about (`suricata-update` on a Linux
  sidebox, or the Windows equivalent) and set the af-packet/adapter interface
  in `suricata.yaml` to the same NIC the monitor sees.

## 3. Python backend as a service

- Python 3.10+ (64-bit). Create a venv and install:

  ```bat
  py -3 -m venv .venv
  .venv\Scripts\pip install -r requirements.txt
  ```

- Run it under **NSSM** or a Windows scheduled task as a *limited* account:

  ```bat
  nssm install SentinelNet "C:\path\to\.venv\Scripts\python.exe" "run.py --live"
  nssm set SentinelNet AppDirectory "C:\path\to\sentinelnet"
  nssm start SentinelNet
  ```

- All paths in code are `pathlib`; file IO is binary/UTF-8 explicit, so the
  repo is POSIX/Windows neutral. Keep secrets out of `config.yaml`:

  ```bat
  setx SENTINELNET_API_TOKEN "long-random-token"
  setx SENTINELNET_WEBHOOK_URL "https://hooks.slack.com/..."
  ```

  (`config.yaml` supports `.env`-style values only through the environment;
  never commit the token.)

## 4. Response adapter (isolation)

The firewall helper needs **Administrator** rights, so run the backend's
response path accordingly - and keep it isolated behind the adapter:

```yaml
response:
  adapter: windows_firewall   # noop | windows_firewall | linux_nft
  dry_run: true               # keep true until you have tested the rule
  isolation_ttl_min: 30
  topology: auto              # auto | passive | inline (see below)
  whitelist: [10.0.0.1, 10.0.0.2]
```

- The adapter shells out with an **argument list** (never a concatenated
  string) to `netsh advfirewall` and only ever handles IPs that passed
  `ipaddress.ip_address()` validation.
- Where the block applies: only on the Windows host itself. Set
  `topology: inline` when this PC carries the client traffic (e.g. it is the
  ICS/NAT gateway for the monitored client - see
  `docs/WINDOWS_CLIENT_CAPTURE.md` and `docs/CROSS_OS_TOPOLOGIES.md`); a
  passive mirror/SPAN box with `topology: passive` only gets **advisory**
  isolation (state + TTL + audit, every row tagged `ADVISORY ONLY`), and the
  dashboard says so.
- Turning dry-run off shows a persistent red **LIVE isolation** badge in the
  dashboard header; the Settings page warns before you disable it.

## 5. Active Directory

- `directory.provider: mock` until a domain controller is available.
- `ldap` (LDAP bind read of account/group data) or `winevent` (Windows event
  log ingestion via `POST /api/ingest/ad-events` with
  `SENTINELNET_API_TOKEN` set) can then be enabled in `config.yaml`.

## 6. Exposing the dashboard

- Default bind is `127.0.0.1`. To expose it: set `server.api_token`, require
  `Authorization: Bearer <token>` on mutating endpoints (already enforced),
  and put the app behind a reverse proxy with TLS (nginx/Caddy/IIS ARR).
- Do not add permissive CORS; the dashboard is served from the same origin.
