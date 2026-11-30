# SentinelNet — Cross-OS Client-Capture Topologies

How to run the same codebase on a **Windows admin PC** or a **Linux admin PC**
capturing the traffic of a client on the *other* OS, how isolation honesty
works, and how to safely test the pipeline with simulated attacks.

Everything here is driven by `config.yaml`; the shipped `config.yaml` is
portable by default:

```yaml
platform: auto            # detected from the running OS (windows | linux)
capture:
  interface: auto         # real NIC auto-picked from `tshark -D`
  tshark_path: tshark     # resolved via PATH, then standard install dirs
response:
  adapter: noop           # noop | linux_nft | windows_firewall
  dry_run: true           # nothing is actually blocked until flipped
  topology: auto          # auto | passive | inline (see below)
```

All relative paths (model, db, eve.json, data dirs) resolve against the
directory containing `config.yaml` — there are no machine-specific paths in
the code or in the shipped config.

---

## 1. Cross-platform basics

| Concern | Windows | Linux |
| --- | --- | --- |
| tshark lookup | PATH, then `%ProgramFiles%\Wireshark` (and x86/ProgramW6432 variants), `%LOCALAPPDATA%\Programs` | PATH, then `/usr/bin`, `/usr/local/bin`, `/opt`, `/snap/bin`, `/usr/sbin` |
| Interface names | `\Device\NPF_{GUID}` or friendly name from `tshark -D` (first token) | `eth0`, `wlan0`, `lo`, `any`, ... |
| Capture privilege | Npcap + elevated (or non-elevated with Npcap's "non-admin" option) | user in the `wireshark` group (`sudo usermod -aG wireshark $USER`, then re-login) |
| Firewall adapter | `windows_firewall` → `netsh advfirewall` (needs Administrator) | `linux_nft` → `iptables` with `--comment sentinelnet` (needs root / CAP_NET_ADMIN) |
| Rule identity | every rule named `SentinelNet-<ip>` | every rule carries `--comment sentinelnet` |

`/api/health` is honest: a component is `ok | degraded | down` with the exact
reason. In particular:

* `tshark -D` run by a user **without** capture rights exits 0 but prints
  "Couldn't run dumpcap" and lists only *remote device types* (ciscodump,
  sshdump, ...). The probe detects this and reports `down` with the exact
  fix — it never fakes a success or treats remote types as interfaces.
* A **LIVE** response adapter that cannot actually cut the client off (e.g.
  a passive mirror with a `passive` topology) makes the `response` health
  component `degraded` and tags every isolation `ADVISORY ONLY`.

`capture.interface: auto` selects a real NIC with this preference:
**hotspot/AP adapter** (Windows Mobile Hotspot / Wi-Fi Direct virtual NIC,
Linux `ap*`/`hostapd*`/AP-mode wireless — the inline interface carrying all
client traffic when the admin PC hosts the hotspot) > concrete NIC > `any` >
loopback (last resort); remote device types are never chosen. The chosen
interface and the reason are visible in `/api/topology` and `/api/health`; set
`capture.interface` explicitly to override.

---

## 2. Topology A — Windows admin captures a Linux client (ICS)

Ready-made config: **`config.examples/windows-admin-linux-client.yaml`**.

Physical setup (on the Windows PC):

1. Plug the Linux client into the Windows PC's Ethernet port.
2. `ncpa.cpl` → WAN adapter (the one with internet) → Properties → **Sharing**:
   share internet through the LAN adapter.
3. ICS assigns the LAN adapter `192.168.137.1` and runs a mini-DHCP server;
   the Linux client gets `192.168.137.x`, gateway `192.168.137.1`.

Windows PC:

```bat
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python.exe bootstrap.py     --console for no-GUI mode
```

Config essentials (already in the example):

```yaml
platform: windows
capture:
  interface: auto                    # or the exact name from tshark -D
  monitored_subnet: 192.168.137.0/24 # ICS default
response:
  adapter: windows_firewall
  dry_run: true                      # flip to false to really block (admin)
  topology: inline                   # the client routes THROUGH this PC
  whitelist: [192.168.137.1]         # never isolate the ICS gateway itself
```

Why `topology: inline`: the client's traffic is NATed through the Windows PC,
so an inbound `netsh advfirewall` block on `192.168.137.x` genuinely cuts the
client's internet. If you instead watch a mirror/SPAN port, use `passive`.

Live verification (only on a network you own):

```bat
:: 1. dry-run sanity
.venv\Scripts\python.exe simulate.py run --score 0.9
:: 2. flip response.dry_run: false in config.yaml, restart in an ELEVATED shell
:: 3. run the simulation again; from the Linux client:
ping 8.8.8.8 -c 3            :: should FAIL while isolated (192.0.2.10 is
                             :: simulated, so do a real client test instead:
                             :: watch a real client hit the threshold, then
                             :: confirm it is cut off, then Release it in the
                             :: dashboard)
:: 4. verify only SentinelNet rules exist:
netsh advfirewall firewall show rule name=SentinelNet-192.168.137.20
:: 5. cleanup:
.venv\Scripts\python.exe simulate.py cleanup
```

---

## 3. Topology B — Linux admin captures a Windows client

Ready-made config: **`config.examples/linux-admin-windows-client.yaml`**.

Physical setup (on the Linux PC): make the Windows client's traffic flow
*through* the Linux host — either NAT:

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s <client_subnet> -j MASQUERADE
sudo iptables -A FORWARD -s <client_subnet> -j ACCEPT
```

or a bridge (`br0`) the Windows client is attached to.

Linux PC:

```bash
sudo pacman -S wireshark-cli          # or apt install tshark
sudo usermod -aG wireshark $USER      # then log out and back in
python -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python bootstrap.py --console --no-browser
```

Config essentials (already in the example):

```yaml
platform: linux
capture:
  interface: auto                    # e.g. eth0 / br0 from tshark -D
  monitored_subnet: 192.168.137.0/24 # the WINDOWS CLIENTS' subnet
response:
  adapter: linux_nft
  dry_run: true                      # flipping to false needs root
  topology: inline                   # this host carries the client traffic
  whitelist: [192.168.137.1]
```

With `topology: auto`, `linux_nft` asks the kernel: `ip_forward=1` → inline
(FORWARD rules cut client traffic); `ip_forward=0` → passive (advisory).

Live verification (root needed):

```bash
.venv/bin/python simulate.py run --score 0.9          # dry-run, forced score
# flip response.dry_run: false, restart as root, then:
sudo iptables -S INPUT  | grep sentinelnet            # only tagged rules
sudo iptables -S FORWARD | grep sentinelnet
.venv/bin/python simulate.py cleanup                  # removes only tagged
```

The adapter only ever adds/removes rules tagged `--comment sentinelnet`
(Windows: named `SentinelNet-<ip>`), and cleanup is state-file driven so it
works after a crash/restart.

---

## 4. Isolation honesty (both topologies)

`response.topology` tells the system where a block reaches:

| topology | meaning | isolation |
| --- | --- | --- |
| `inline` | this host carries the client traffic (NAT/ICS/bridge/Wi-Fi hotspot gateway) | real block for routed client traffic |
| `passive` | mirror/SPAN/bridge tap, or the client is on *someone else's* gateway (e.g. a phone's hotspot) | **advisory only**: incident state, TTL, audit, dashboard — but the client is NOT cut off |
| `auto` | adapter verifies: Linux checks `ip_forward` **and** that this host holds an address in `capture.monitored_subnet`; Windows checks that this host holds an address in `capture.monitored_subnet` (via `netsh`/`ipconfig`) | as verified, with the exact reason in `/api/topology` |

The honesty is enforced, not cosmetic:

* `adapter.inline_effective(topology)` is consulted by the policy and health.
* When LIVE but not inline-effective, every audit row gets
  `… | ADVISORY ONLY - <reason>` and incidents broadcast
  `inline_effective: false` + `topology_note` (the sidebar and Settings page
  surface it).
* Health `response` component = `degraded` in that posture; `/api/topology`
  exposes the same facts.
* `dry_run: true` never touches a firewall; the audit records `dry_run=1`.

The Windows firewall adapter blocks `dir=in` and `dir=out` `remoteip=<ip>`
rules on the Windows host; the Linux adapter inserts INPUT, OUTPUT and FORWARD
rules and rolls back all three if any one fails (no half-applied isolation).

`topology: auto` is **evidence-based**, not a guess, and it knows the two
common "this PC is NOT the client's gateway" traps:

* the client sits on a **phone-hosted hotspot** (`192.168.47.x`, phone is the
  router) — the admin PC holds no address in that subnet, so `auto` reports
  *advisory* even if the host is otherwise forwarding;
* the Linux host holds the client subnet's gateway address but
  `ip_forward=0` — the clients cannot route through it yet, so `auto` reports
  *advisory* with the exact `ip_forward`/`MASQUERADE`/`FORWARD ACCEPT` fix.

`auto` never claims *inline* unless the host demonstrably carries that
subnet's traffic.

---

## 5. Safe simulated-attack testing

The harness (`simulate.py`, dashboard **Simulation** page,
`POST /api/simulate/run`) drives the REAL pipeline (FlowAggregator → model →
policy → db) with synthetic traffic and is safe by construction:

* **TEST-NET-1 only** — simulated sources are `192.0.2.10` (attacker) and
  `192.0.2.20` (benign), RFC 5737 documentation addresses that can never
  collide with a real lab client.
* **dry-run forced** from the dashboard/API; the CLI only relaxes this with
  explicit `--allow-live` (in-process mode), and cleanup still releases
  everything afterwards.
* **Guaranteed cleanup** after every run: releases any simulated isolation,
  purges every `192.0.2.x` row (flows, suricata_alerts, incidents,
  actions_audit, domains, hosts), removes only TEST-NET-1 residual firewall
  rules (never a blanket `cleanup_all` that would free real hosts), and
  restores the live adapter's dry-run flag and state dir. The sim's isolation
  state lives in a per-run dir (`data/simulate/isolation-<pid>/`) so it can
  never clear the LIVE adapter's recorded isolations.

Scenarios: `benign`, `port_scan`, `web_attack`, `dos_burst`, `dns_anomaly`,
`suricata_alert`, `all` (default; 140 flows, 40 domain events, 2 incidents).

```bash
# in-process (temp db, no server needed)
.venv/bin/python simulate.py run                          # live model
.venv/bin/python simulate.py run --score 0.9              # deterministic: isolates
.venv/bin/python simulate.py run --score 0.7              # deterministic: awaiting approval
.venv/bin/python simulate.py run --score 0.3              # deterministic: no incident
.venv/bin/python simulate.py run --scenario port_scan     # single scenario
.venv/bin/python simulate.py cleanup                      # remove leftovers (repeatable)

# against a running dashboard (UI updates live)
.venv/bin/python run.py --demo &                          # or --live
.venv/bin/python simulate.py run --api http://127.0.0.1:8080 --score 0.9
```

Verification: exit code 0 / `ok: true` means every check passed:

* `flows_recorded`, `domains_captured` (only when the plan generates domains)
* `incident_created`, `isolation_transition`, `host_isolated_state`,
  `dry_run_recorded` (for score ≥ isolate and non-whitelisted attacker)
* `suricata_alert_ingested` (SIMULATE-prefixed alert), `cleanup_complete`

Confirm cleanup independently:

```bash
.venv/bin/python - <<'PY'
from backend.db import Database
db = Database("data/sentinelnet.db")
for t, c in [("flows","src_ip"),("suricata_alerts","src_ip"),("incidents","src_ip"),
             ("actions_audit","ip"),("domains","src_ip"),("hosts","ip")]:
    print(t, db.scalar(f"SELECT COUNT(*) FROM {t} WHERE {c} LIKE ?", ("192.0.2.%",)))
PY
# expect: 0 in every table
```

or `POST /api/simulate/cleanup` and check `residual_test_after == []`.

Notes: with a **forced score** every simulated flow (including the benign
client) gets that score, so both sources can escalate — that is by design and
is why cleanup purges both. The `no_incident_below_threshold` check applies to
score < alert.

---

## 6. Dashboard additions

* **Simulation** page (sidebar): scenario cards, optional forced-score input,
  Run → `POST /api/simulate/run`, PASS/FAIL check rows, per-scenario results,
  cleanup summary, and a "Clean up leftovers" button
  (`POST /api/simulate/cleanup`).
* **Traffic** page: "Network contacts" (DNS qname, TLS SNI, HTTP Host and
  Suricata metadata; `GET /api/domains?range=…`) is separate from "Verified
  website visits" (`GET /api/visited-sites`), which is populated only by the
  explicitly paired browser extension. Packet/domain evidence never creates a visit.
* **Users** page: MAC column (source MAC learned from `eth.src`/`wlan.sa` for
  monitored-subnet clients — the cross-OS client fingerprint).
* **Settings** page: "Topology & isolation reach" card
  (`GET /api/topology`) showing platform, adapter, mode, monitor position,
  and an ADVISORY-ONLY warning when LIVE isolation cannot cut the client off.
* **Sidebar**: isolation mode line flags "advisory only" when a LIVE adapter
  is not inline-effective; incident broadcasts toast the same.

---

## 7. Verifying these without a physical client — the fake-client lab

A lot of this *is* testable without a real client, using
`lab/fake_client_lab.py` (see `lab/README.md` for the full walkthrough). It
builds a throwaway **network namespace** containing a virtual client
(192.168.137.10), the SentinelNet host (192.168.137.1, the admin), and a fake
WAN (203.0.113.10), runs the **real pipeline in live mode** against real
packets, and checks each item below end-to-end:

```bash
.venv/bin/pip install scapy
unshare -Urn -- .venv/bin/python lab/fake_client_lab.py     # 31 checks, ~90s
```

What it proves, item by item:

1. **Live capture rights** — the *honest-failure* path: capture genuinely
   fails (dumpcap can't run in a rootless netns, the same failure class as no
   wireshark-group / non-elevated Npcap) and `/api/health` reports `tshark:
   down` with the exact reason while the model, tailer, policy and API keep
   working. The *success* path (with real capture rights) still needs a host.
2. **Live firewall changes** — the adapter's tagged rules **really drop** the
   client's packets (reachability fails, kernel counters increment) and the
   analyst release (via the real API) removes them and restores connectivity.
3. **ICS/NAT behaviour** — `ip route get` + a real HTTP exchange traverse the
   MASQUERADE path; after isolation the same request no longer arrives.
4. **Suricata** — the eve.json tailer (the part SentinelNet owns) is exercised
   by a realistic producer side process (the documented side-container
   pattern). The Suricata binary itself still needs installing.
5. **Model availability** — the real `random_forest.pkl` scores the real
   captured flows; the lab reports the model's own (honest) verdict.
6. **Client MAC visibility** — the client MAC is learned from `eth.src`, and
   the "router in between" case is demonstrated (the learned MAC is the
   router's, not the client's).

The lab also found and motivated four real fixes (see `lab/README.md`): the
`dns.qname`→`dns.qry.name` rename breaking live capture on tshark 4.2+, the
capture filter wrongly passed in `--pcap` mode, positional `iptables -D`
silently failing on the nftables backend, and `/32` rule normalisation being
missed by residual detection.

## 8. What still needs the real gear (per deployment)

After the lab, the only items that genuinely require the physical hardware and
a one-time manual check per deployment are:

1. **Live capture *success*** — that `tshark` actually captures once the user
   has wireshark-group (Linux) or Npcap/elevation (Windows). The lab covers
   the failure/honesty path, not a working capture.
2. **Real firewall on the real host** — the lab proves the adapter's kernel
   effect in a netns; on the production host confirm the exact command shapes
   once (root/Administrator), and that your host's iptables/netsh policy
   doesn't already conflict with `--comment sentinelnet` / `SentinelNet-<ip>`.
3. **Physical NAT/ICS wiring** — that the *real* client routes through the
   admin PC (cable/ICS/`ip_forward`+MASQUERADE). Check from the client with
   `ipconfig` / `ip route get 8.8.8.8`.
4. **Suricata binary on Arch** — AUR only (`paru -S suricata`); the example
   config points at `data/suricata/eve.json` (a side container/VM can write it).
5. **Windows client MACs over real 802.11/Ethernet** — the lab uses wired
   veths; confirm on the real radio/wire, remembering a router between admin
   and client shows the router's MAC, not the client's.

---

## 9. Topology C — Admin PC hosts the Mobile Hotspot (Wi-Fi)

A very common real-world setup: the **admin PC itself is the router** for
phones and laptops, via its own Wi-Fi hotspot. SentinelNet fully supports it
on both OSes, and `interface: auto` + `topology: auto` are built to detect
exactly this topology.

**Ready-made configs:**

| OS | Example config |
| --- | --- |
| Windows Mobile Hotspot / ICS | `config.examples/windows-mobile-hotspot.yaml` |
| Linux NetworkManager/hostapd hotspot | `config.examples/linux-wifi-hotspot.yaml` |

### 9.1 Windows Mobile Hotspot (admin PC is the gateway)

Physical:

```
[phone/laptop] --Wi-Fi--> [Mobile Hotspot adapter] 192.168.137.1/24
      client 192.168.137.x          |
                            [WAN adapter] (internet)
```

Setup (on the Windows PC):

1. **Settings → Network & Internet → Mobile hotspot** (or *ncpa.cpl*:
   WAN adapter → Properties → Sharing → "Allow other network users to
   connect through this computer's Internet connection" — ICS on the
   virtual/Ethernet adapter). Windows creates a virtual AP adapter, assigns
   it `192.168.137.1/24` (default) and runs a mini-DHCP server.
2. Connect the client; it gets `192.168.137.x`, gateway `192.168.137.1`.
3. Find the capture interface: `tshark -D` — the hotspot shows up as a
   virtual adapter whose **description** contains `Mobile Hotspot`,
   `Wi-Fi Direct` or `Local Area Connection*` (the NPF device name itself is
   a GUID). `capture.interface: auto` prefers this hotspot adapter over the
   WAN adapter and loopback, and never picks remote device types
   (`ciscodump`, `udpdump`, ...).
4. Run with the example config:

```bat
copy config.examples\windows-mobile-hotspot.yaml config.yaml
.venv\Scripts\python.exe run.py
```

Why isolation is real here: the client's traffic is NATed **through** the
admin PC (it is the gateway), so the `windows_firewall` adapter's inbound
`SentinelNet-<ip>` block genuinely cuts the client's internet. The config
therefore ships with `response.topology: inline` and
`whitelist: [192.168.137.1]` (never isolate the gateway itself). With
`topology: auto`, the adapter *verifies* inline status by reading this PC's
own IP addresses (`netsh interface ipv4 show addresses`, cached) and
checking one is in `capture.monitored_subnet` — i.e. this PC really is the
hotspot gateway.

### 9.2 Linux Wi-Fi hotspot (NetworkManager or hostapd)

Physical:

```
[phone/laptop] --Wi-Fi--> [AP interface] 192.168.137.1/24  (ip_forward=1)
      client 192.168.137.x          |  MASQUERADE + FORWARD ACCEPT
                            [WAN adapter] (internet)
```

Setup (on the Linux PC):

1. **NetworkManager built-in hotspot** (easiest):
   `nmcli connection add type wifi ifname wlan0 con-name Hotspot
   ssid SentinelNet ap-isolation no`, enable it with
   `nmcli connection up Hotspot` — NM handles DHCP and, when the connection
   is a hotspot, sets up forwarding/NAT for you. Or use `hostapd` +
   `dnsmasq` (or a distro's hotspot tool), giving the AP interface
   `192.168.137.1/24`.
2. Make sure the host really forwards (NM hotspot does; hostapd needs this):

```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -A FORWARD -s 192.168.137.0/24 -j ACCEPT
sudo iptables -t nat -A POSTROUTING -s 192.168.137.0/24 -j MASQUERADE
```

3. Capture rights: `sudo usermod -aG wireshark $USER` (re-login). The AP
   interface shows in `tshark -D` as `ap0`/`hostapd0`/`wlan0ap0` (or a
   `wlan*` whose description mentions AP/access-point/hotspot).
   `capture.interface: auto` prefers it over the WAN adapter. Note: a plain
   `wlan0` with **no** AP signal is NOT treated as the hotspot — it may be
   the PC's own Wi-Fi *client* connection, and capturing that would show
   upstream traffic, not clients.
4. Run with the example config:

```bash
cp config.examples/linux-wifi-hotspot.yaml config.yaml
.venv/bin/python run.py
```

With `topology: auto`, `linux_nft` requires **both** `ip_forward=1` **and**
a local address in `monitored_subnet` to call it inline — so a half-set-up
hotspot (gateway IP assigned but forwarding off) is reported as *advisory*
with the exact fix, not as a working block.

### 9.3 Admin-PC hotspot vs phone-hosted hotspot (important distinction)

| | Admin PC hosts the hotspot | **Phone** hosts the hotspot |
| --- | --- | --- |
| Router | the admin PC | the phone (`192.168.47.1`) |
| Client subnet | the admin PC's (e.g. `192.168.137.0/24`) | the phone's (`192.168.47.0/24`) |
| Does client traffic pass through the admin PC? | **yes** | no — the admin PC is just another device on the phone's network |
| `topology` | `inline` (verified by `auto`) | `passive` — isolation is **advisory only** |
| Can SentinelNet capture the client? | yes, on the hotspot adapter (Wi-Fi frames, so MAC learning works) | only if the admin PC can see the LAN (e.g. also wired to the same switch); on a pure Wi-Fi phone hotspot, capture the phone's SSID in monitor mode or use a wired client |

`topology: auto` detects the phone-hotspot trap on both OSes: the admin PC
holds **no** address in the phone's `192.168.47.0/24`, so `auto` reports
advisory ("no local address in 192.168.47.0/24 - this host is NOT the
gateway for those clients") instead of a false *inline*. Set `topology`
explicitly only when you know your wiring.

### 9.4 Verifying the hotspot topology

```bash
# from the client: its default route must point at the admin PC
ip route get 8.8.8.8          # -> 8.8.8.8 via 192.168.137.1 ...
ipconfig | findstr Gateway    # Windows client: Gateway 192.168.137.1

# on the admin PC: /api/topology must say inline_effective: true
curl -s http://127.0.0.1:8080/api/topology
#   "topology": "auto" (or "inline"), "inline_effective": true,
#   "note": "...holds 192.168.137.1 in 192.168.137.0/24 - it is the gateway..."

# dry-run first, then live on a lab net only:
.venv/bin/python simulate.py run --score 0.9      # dry-run, verify checks
# flip response.dry_run: false (elevated), restart, repeat, then:
.venv/bin/python simulate.py cleanup              # removes only tagged rules
```

MAC visibility: on a Wi-Fi hotspot the captured frames carry the client's
Wi-Fi BSSID/MAC in `eth.src`, so the Users page's MAC column shows real
client MACs (unlike a phone-hotspot where you'd see the phone's interface).

## 10. Domain blocking and manual isolation

Both laptops are yours, so this is the demo path that shows *what a client
visits*, *blocking a chosen website*, and *cutting one client off* while the
existing IDS/IPS (Suricata, ML scoring, incidents) keeps working.

### 10.1 Configuration

```yaml
domain_block:
  enabled: false        # turn on for the demo
  dns_listen: auto      # first local address in capture.monitored_subnet
  upstream: 1.1.1.1     # resolver for names that are not blocked
  block_dot_doh: true   # drop outbound TCP/853 + UDP/443 (LIVE only)
```

`response.dry_run` keeps its default `true`. With dry-run on, no firewall rule
is touched and no system DNS setting is changed. The DNS sinkhole is a
harmless userspace UDP server, so it still answers blocked names when
`domain_block.enabled: true`; every action is logged with a "dry-run" prefix.
`/api/health` exposes the component `domain_block` (`ok | degraded | down`
with a reason).

### 10.2 How it works

* **A - DNS sinkhole (primary).** A built-in stdlib UDP DNS server binds the
  hotspot gateway address (e.g. `192.168.137.1`) on port 53. It matches the
  query name against the blocklist for the asking client (scope `all` or that
  IP; subdomains match, so `example.com` also blocks `a.example.com`), answers
  a match with `A=0.0.0.0` (empty AAAA) and forwards everything else to
  `domain_block.upstream`. It runs in a daemon thread and a bad packet never
  crashes the app.
* **B - Dynamic IP block (fallback).** If the sinkhole cannot bind port 53,
  capture records of a blocked domain (DNS answer / TLS SNI / HTTP Host)
  make SentinelNet resolve the name and ask the response adapter to drop the
  resolved destination IPs for that client for
  `response.isolation_ttl_min`, with tagged rules (`--comment
  sentinelnet-domain` on Linux, rule name `SentinelNet-dom-<ip>` on Windows).
  **Best effort:** CDN IPs are shared, so this can over-block other services.

The `domains` table is network contact only: HTTPS hides the URL path, so the
dashboard shows *domain names* (DNS qname, TLS SNI, HTTP Host), never full
URLs, and never calls them "verified visits".

### 10.3 Windows caveat (ICS / Mobile Hotspot)

Windows Internet Connection Sharing and Mobile Hotspot already run a DNS proxy
on `192.168.137.1:53`. The sinkhole cannot bind that address:port, so it
reports `degraded` and falls back to mechanism B. To use the sinkhole:

1. Stop the hotspot / ICS DNS proxy, then start SentinelNet first; or
2. Set `domain_block.dns_listen` to another address on this PC that the
   sinkhole can bind, and hand that IP to the client as its DNS server.

Find what holds the port: `netstat -ano | findstr :53`, then
`tasklist /FI "PID eq <pid>"`.

### 10.4 DoH / QUIC bypass caveat

A browser using DNS-over-HTTPS (DoH) or QUIC (HTTP/3) bypasses a plain DNS
sinkhole: the name is hidden inside encrypted traffic. With
`block_dot_doh: true` and `dry_run: false`, SentinelNet additionally drops
outbound TCP/853 (DoT) and UDP/443 (QUIC) from the monitored subnet (tagged
`sentinelnet-doh` / `SentinelNet-doh-*` rules, reversible). For the demo also
disable browser Secure DNS: Chrome/Edge - Settings > Privacy and security >
Security > "Use secure DNS" = OFF; Firefox - Privacy & Security > DNS over
HTTPS = Off.

### 10.5 Manually isolating a client

`POST /api/hosts/{ip}/isolate` runs the same path as automatic isolation
(`PolicyEngine._isolate`), so `dry_run` and the isolation TTL behave identically,
and it writes an `actions_audit` row with actor `analyst`. It refuses with 400
for the gateway (`192.168.137.1`) and anything in `response.whitelist`. The
Users page exposes it as "Isolate client" with a confirm dialog and a
persistent warning when `dry_run` is false; Release stays available.

### 10.6 Demo script

1. Laptop A: start the Mobile Hotspot (`192.168.137.1/24`) and SentinelNet in
   live mode. Laptop B: connect to the hotspot.
2. Laptop B: disable DoH in the browser (10.4).
3. Browse a few sites on laptop B and watch the Traffic page
   "Websites visited by clients" table (auto-refresh every 5 s).
4. Block a domain (all clients, or just that client); reload on laptop B and
   show it fail. Unblock restores it.
5. IDS/IPS still works: `.venv/bin/python simulate.py run --score 0.9`
   (safe and self-cleaning), or trigger a real alert.
6. Users page: "Isolate client" on laptop B, confirm, show it is cut off,
   then Release.
7. `.venv/bin/python simulate.py cleanup`.
