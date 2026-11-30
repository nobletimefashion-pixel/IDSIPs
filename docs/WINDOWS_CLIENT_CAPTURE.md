# Windows: capture traffic from a client connected via Ethernet

Goal: admin PC shares its internet connection to a client over Ethernet, and
SentinelNet (TShark + Suricata) inspects that client's traffic.

## 1. Physical / OS setup (on the Windows admin PC)

1. Plug the client into the admin PC's Ethernet port (or a switch uplinked to it).
2. Open `ncpa.cpl` (Network Connections).
3. Identify two adapters:
   - WAN adapter = the one with internet (Wi-Fi or Ethernet to router).
   - LAN adapter = the one facing the client (Ethernet).
4. Right-click WAN adapter -> Properties -> Sharing tab:
   - Check "Allow other network users to connect through this computer's
     Internet connection".
   - Select the LAN adapter in the dropdown.
   - (Optional) Allow "Control of shared Internet connection" is not needed.
5. Windows ICS will assign the LAN adapter an IP in 192.168.137.0/24
   (default) and run a mini-DHCP server. The client should get an IP like
   192.168.137.x with gateway 192.168.137.1.

## 2. Find the capture interface name

In an Administrator command prompt:

    "C:\Program Files\Wireshark\tshark.exe" -D

Note the exact name of the LAN adapter (e.g. "Ethernet", "Ethernet 2").
Use that exact string in config.yaml - or leave `interface: auto` and the
startup probe will pick a real NIC for you (it prefers a hotspot/AP adapter -
Mobile Hotspot, Wi-Fi Direct virtual, ICS "Local Area Connection*" - over a
concrete NIC, then "any"/loopback, and never picks remote device types).

## 3. Update sentinelnet/config.yaml

    platform: windows
    capture:
      interface: "<LAN adapter name from tshark -D>"
      tshark_path: "C:\\Program Files\\Wireshark\\tshark.exe"
      capture_filter: tcp or udp
      monitored_subnet: 192.168.137.0/24   # ICS default; change if you
                                            # customized ICS subnet
    response:
      adapter: windows_firewall
      dry_run: true            # keep true until you trust isolation
      topology: inline         # this PC IS the client's ICS gateway, so an
                               # inbound block genuinely cuts the client off
    directory:
      provider: mock           # or ldap/winevent if you have AD

If you changed the ICS subnet, update monitored_subnet to match.

## 4. Install Suricata (optional but recommended for signatures)

- Install Suricata for Windows (MSI) so it writes eve.json.
- Set suricata.eve_path to where eve.json is written.
- Start Suricata on the LAN adapter, e.g.:
    suricata.exe -c suricata.yaml -i "<LAN adapter name>" -l data\suricata

## 5. Run SentinelNet

    .venv\Scripts\python.exe bootstrap.py

The bootstrapper will verify/install dependencies, tshark, Suricata rules,
initialize the DB and model, then launch the dashboard. Open
http://127.0.0.1:8080 and check /api/health -> tshark/suricata ok.

## 6. Verify client traffic is captured

From the client, browse a few sites / run a ping. On the dashboard you should
see flows appear under Flows and the monitored_subnet clients under Top sources.
If tshark shows "down", re-check the interface name and that the LAN adapter
is UP.

## 7. (Optional) Enforce isolation

Keep dry_run: true until tested. To actually block a host, set
response.dry_run: false (requires Administrator rights for netsh). Because
this Windows PC is the client's ICS gateway, set response.topology: inline so
the UI/audit know the inbound block genuinely cuts the client off. If you were
instead monitoring a mirror/SPAN port, leave topology passive - then isolation
is advisory (state/TTL/audit only) and the dashboard says so.

---

## 8. Variant: the admin PC hosts the Mobile Hotspot (Wi-Fi clients)

Same idea as above, but the clients connect to the admin PC's **Mobile
Hotspot** (Wi-Fi) instead of an Ethernet port - the admin PC is their
gateway/router. Ready-made config:
`config.examples/windows-mobile-hotspot.yaml`; the full guide (including the
Linux hotspot variant) is in `docs/CROSS_OS_TOPOLOGIES.md` section 9.

Setup (on the Windows admin PC):

1. Settings -> Network & Internet -> **Mobile hotspot** -> On (or ICS:
   `ncpa.cpl` -> WAN adapter -> Properties -> Sharing -> share internet
   through a second adapter). Windows creates a virtual AP adapter, assigns
   it **192.168.137.1/24** (default) and runs a mini-DHCP server.
2. Connect the client(s); they get 192.168.137.x with gateway 192.168.137.1.
3. Find the capture interface with `tshark -D`. The hotspot is a virtual
   adapter whose description contains "Mobile Hotspot", "Wi-Fi Direct" or
   "Local Area Connection*" (the NPF name itself is a GUID). Leave
   `capture.interface: auto` - it **prefers this hotspot adapter** over the
   WAN adapter that has the internet (capturing the WAN would see upstream,
   not the clients).
4. config.yaml essentials (all in the example config):

    platform: windows
    capture:
      interface: auto            # or the exact hotspot adapter from tshark -D
      monitored_subnet: 192.168.137.0/24   # Mobile Hotspot/ICS default
    response:
      adapter: windows_firewall
      dry_run: true
      topology: inline           # the hotspot clients route THROUGH this PC
      whitelist:
      - 192.168.137.1            # never isolate the hotspot gateway (this PC)

Why `inline` is correct here: every hotspot client's internet is NATed
through this PC (it is their router), so the `windows_firewall` inbound
block on 192.168.137.x genuinely cuts the client off. With `topology: auto`
the adapter verifies this itself: it reads this PC's own IP addresses
(`netsh interface ipv4 show addresses`) and confirms one is in
`monitored_subnet` (i.e. the PC really holds 192.168.137.1).

**This PC's hotspot is NOT the same as a phone's hotspot.** If the clients
are connected to a *phone*'s hotspot (phone = router at 192.168.47.1, this
PC is just another device on 192.168.47.x), the client traffic does **not**
flow through this PC: use `topology: passive` and treat isolation as
advisory - `topology: auto` detects exactly this and reports advisory
("no local address in 192.168.47.0/24 - NOT the gateway") instead of a
false inline.

Verification: from a client, `ipconfig | findstr Gateway` must show
192.168.137.1; on the admin PC, `/api/topology` must report
`inline_effective: true` with the "holds 192.168.137.1 in 192.168.137.0/24"
note. Bonus over wired ICS: Wi-Fi frames carry the client MAC in `eth.src`,
so the Users page MAC column shows each client's real MAC.
