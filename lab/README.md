# SentinelNet — fake-client lab (verifies the 6 hardware items without a client)

`lab/fake_client_lab.py` builds a throwaway **network namespace lab** with a
virtual client, runs the **real pipeline in live mode** against real packets,
and verifies every "needs real hardware" item from
`docs/CROSS_OS_TOPOLOGIES.md` section 7 — on a dev machine with **no physical
client** and **no root**.

```
[client ns]  192.168.137.10   MAC aa:bb:cc:dd:ee:ff   (fake monitored client)
      |  veth
[admin ns]   192.168.137.1  +  203.0.113.1            (SentinelNet LIVE here)
      |  veth        ip_forward=1 + MASQUERADE
[wan ns]     203.0.113.10                            (fake "internet" server)
```

Everything runs inside one `unshare -Urn` (rootless user + network namespace):
the veths, NAT, firewall rules, scapy traffic, the pipeline, and the API.
The host kernel/host iptables are never touched — the lab prints the netns
identity and a final check confirms the host firewall has no sentinelnet rules.

## Run

```bash
cd sentinelnet
.venv/bin/pip install scapy                       # lab's only extra dependency
unshare -Urn -- .venv/bin/python lab/fake_client_lab.py
# -> ~90s; exit 0 + "RESULT: 31 passed, 0 failed"; report at lab/report.json
```

Needs: `unshare` with user namespaces enabled (`kernel.unprivileged_userns_clone=1`,
default on Arch), `iptables` (nft backend), `tshark`, `scapy`.

## What each item becomes

| # | Doc limitation | What the lab proves |
|---|----------------|---------------------|
| 1 | capture rights | **Honest failure path**: dumpcap (setcap binary) refuses to run from a rootless userns — the same failure class as no-wireshark-group / non-elevated Npcap. `tshark` live capture fails, `/api/health` reports `tshark: down` with the exact reason, and the rest of the pipeline (model, tailer, policy, API) keeps working. The *success* path (with real capture rights) still needs a real host. |
| 2 | live firewall effect | **Real kernel effect**: the `linux_nft` adapter's tagged rules genuinely DROP the client's packets inside the netns (reachability fails, kernel packet counters increment), and the analyst **release via the real API** removes every rule and restores connectivity (verified by the adapter, re-checked by the lab). |
| 3 | ICS/NAT behaviour | **Fully verified**: `ip route get` from the client shows the admin gateway; a real TCP/HTTP exchange traverses the MASQUERADE path and the fake WAN confirms it; after isolation the same request no longer arrives. |
| 4 | Suricata binary | The tailer (the part SentinelNet owns) is verified against a **realistic eve.json producer side process** — exactly the documented "side container writes eve.json" pattern. The Suricata binary itself still needs installing (AUR on Arch). |
| 5 | model availability | The **real** `models/random_forest.pkl` scores the real captured flows; the lab reports the model's own verdict (honestly: synthetic scans scored below the isolate threshold, so the policy path is then exercised deterministically with a forced score — the same seam the simulation uses). |
| 6 | client MAC visibility | The client MAC is learned from `eth.src` of captured frames; the **"router in between"** case is demonstrated: a frame with a router's MAC but a different IP yields a hosts row whose MAC is the *router's* — exactly the documented limitation. |

Bonus: the **simulation harness** runs against the same live pipeline (real
adapter) and self-cleans (0 `192.0.2.x` rows left).

## Cleanup guarantees

* isolation released and verified (no `sentinelnet` rule remains in the netns)
* lab db/eve/tap/config removed (`data/lab/` deleted)
* netns torn down when the lab process exits
* host firewall verified untouched

## The real bugs the lab found

The lab was run against unmodified code and exposed **four genuine product
bugs** (all fixed, all covered by regression tests):

1. **`dns.qname` vs `dns.qry.name`** — Wireshark 4.2+ renamed the field;
   tshark exits 1 when *any* requested field is unknown, so live capture was
   **completely broken on this machine** (and any modern tshark).
   Fix: `build_args` probes the binary's field table (`tshark -G fields`,
   `discovery.tshark_field_support`) and picks the name it knows.
   Tests: `tests/test_tshark_capture.py`.
2. **`-f` in `-r` (pcap) mode** — `build_args` passed the capture filter when
   reading a file; tshark rejects it ("Only read filters…") and exits 1, so
   **`run.py --pcap` replayed zero packets**. Fix: `-f` is live-mode only.
3. **positional `iptables -D` on the nftables backend** — `release()` built
   `iptables -D INPUT 1 -s <ip> …`; the nft backend rejects position+spec
   ("Illegal option --source"), so **every release was a silent no-op that
   still reported success** — a host could stay isolated forever.
   Fix: delete by spec; `release()` now **verifies** the rules are gone and
   returns failure otherwise.
4. **`/32` in `iptables -S` output** — the kernel normalizes `-s <ip>` to
   `-s <ip>/32`; `_is_ip()` rejected that, so `residual_rules()`/
   `cleanup_all()` **missed every real rule and reported clean**.
   Fix: `_ip_of()` strips the mask.
