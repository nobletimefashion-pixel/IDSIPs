"""Windows Firewall adapter: netsh advfirewall rules on THIS Windows host.

Scope of the block:
  * `dir=in  action=block remoteip=X` - blocks packets FROM X that arrive
    at this Windows host
  * `dir=out action=block remoteip=X` - blocks packets TO X sent by this
    Windows host

Where the block applies:
  * ICS/NAT gateway - including the **Mobile Hotspot** topology (Windows
    Mobile Hotspot / ICS on an Ethernet adapter): the client gets internet
    *through* this PC, so blocking the client's IP inbound genuinely cuts
    its internet via this host - effective isolation. Set
    response.topology: inline (or `auto`, which verifies it: this PC must
    hold the monitored subnet's gateway address, e.g. 192.168.137.1).
  * passive monitor / same-LAN peer (e.g. the client is on a *phone's*
    hotspot and this PC is just another device on that network): the host
    is not in the client's path, so the rule changes nothing for the client
    - isolation is ADVISORY.

Requires an elevated (Administrator) shell for netsh to add rules.
Every rule is named "SentinelNet-<ip>" so cleanup removes only rules this
tool created.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import time
from pathlib import Path

from .base import (DOH_RULE_PREFIX, DOM_RULE_PREFIX, RULE_PREFIX,
                   ResponseAdapter, run_cmd, validate_ip)

log = logging.getLogger("sentinelnet.response")

# `netsh interface ipv4 show addresses` -> "    192.168.137.1" lines
_ADDR_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_GATEWAY_PROBE_TTL_S = 30.0


class WindowsFirewallAdapter(ResponseAdapter):
    name = "windows_firewall"

    def __init__(self, dry_run: bool = True, state_dir: str | Path | None = None):
        super().__init__(dry_run=dry_run, state_dir=state_dir)
        # cache for the "is this PC the gateway of X" probe: health and the
        # policy call inline_effective() often; netsh/ipconfig must not run
        # on every call
        self._gw_probe_at = 0.0
        self._gw_addrs: set[str] | None = None

    @staticmethod
    def _rule(ip: str) -> str:
        return f"{RULE_PREFIX}{ip}"

    def _local_ipv4_addresses(self) -> set[str] | None:
        """This host's IPv4 addresses via netsh/ipconfig (cached 30s), or
        None when the probe is impossible (non-Windows, missing tools)."""
        if time.time() - self._gw_probe_at < _GATEWAY_PROBE_TTL_S:
            return self._gw_addrs
        addrs: set[str] | None = None
        for cmd in (["netsh", "interface", "ipv4", "show", "addresses"],
                    ["ipconfig"]):
            ok, out = run_cmd(cmd)
            if ok:
                addrs = set()
                for m in _ADDR_RE.finditer(out):
                    try:
                        ipaddress.ip_address(m.group(1))
                        addrs.add(m.group(1))
                    except ValueError:
                        pass
                break  # first command that works wins
        self._gw_probe_at = time.time()
        self._gw_addrs = addrs
        return addrs

    def _holds_subnet(self, monitored_subnet: str | None) -> tuple[bool, str]:
        """Does THIS host hold an address inside the monitored subnet (i.e.
        it is a gateway for those clients - the ICS/Mobile Hotspot case)?"""
        if not monitored_subnet:
            return False, "no monitored_subnet configured to verify against"
        try:
            net = ipaddress.ip_network(monitored_subnet, strict=False)
        except ValueError as e:
            return False, f"invalid monitored_subnet '{monitored_subnet}': {e}"
        addrs = self._local_ipv4_addresses()
        if addrs is None:
            return False, ("could not read this host's IP addresses "
                           "(netsh/ipconfig unavailable) - set response.topology "
                           "explicitly (inline if this PC is the client's gateway, "
                           "else passive)")
        mine = [a for a in sorted(addrs) if ipaddress.ip_address(a) in net]
        if mine:
            return True, (f"this host holds {', '.join(mine[:3])} in "
                          f"{monitored_subnet} - it is the gateway for those "
                          f"clients (ICS/Mobile Hotspot); inbound block cuts "
                          f"them off")
        return False, (f"no local address in {monitored_subnet} - this host is "
                       f"NOT the gateway for those clients (their traffic does "
                       f"not route through here, e.g. a phone-hosted hotspot); "
                       f"isolation is advisory")

    def isolate(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        if self.dry_run:
            return True, f"would block {ip} via netsh advfirewall (dry-run)"
        for direction in ("in", "out"):
            ok, msg = run_cmd([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={self._rule(ip)}",
                f"dir={direction}", "action=block", f"remoteip={ip}",
            ])
            if not ok:
                return False, f"failed to add {direction} rule for {ip}: {msg}"
        self._record_isolation(ip)
        return True, f"blocked {ip} (netsh advfirewall in/out)"

    def release(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        if self.dry_run:
            self._forget_isolation(ip)
            return True, f"would remove firewall rules for {ip} (dry-run)"
        ok, msg = run_cmd([
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={self._rule(ip)}",
        ])
        self._forget_isolation(ip)
        return (True, f"removed rules for {ip}") if ok else (False, msg)

    # ------------------------------------------------------------ residual
    def _rule_exists(self, ip: str) -> bool:
        ok, out = run_cmd([
            "netsh", "advfirewall", "firewall", "show", "rule",
            f"name={self._rule(ip)}",
        ])
        if not ok:
            return False
        return self._rule(ip) in out

    def residual_rules(self) -> list[str]:
        if self.dry_run:
            return self._read_state()
        found = [ip for ip in self._read_state() if self._rule_exists(ip)]
        # never trust the state file alone if we can query the firewall
        return found

    def inline_effective(self, topology: str = "auto",
                         monitored_subnet: str | None = None) -> tuple[bool, str]:
        if self.dry_run:
            return False, "dry-run: nothing is actually blocked"
        if topology == "passive":
            return False, ("passive monitor: rules only affect traffic to/from this "
                           "Windows host - a client on the mirror is NOT cut off; "
                           "isolation is advisory (state, TTL, audit)")
        if topology == "inline":
            return True, ("inline: client traffic flows through this Windows host "
                          "(ICS/NAT/Mobile Hotspot gateway) - inbound block cuts "
                          "the client off")
        # auto: verify this PC actually holds the monitored subnet (gateway)
        holds, detail = self._holds_subnet(monitored_subnet)
        if holds:
            return True, (f"auto-detected inline: {detail}")
        return False, (f"auto-detected advisory: {detail} - set "
                       "response.topology: inline to assert gateway status")

    # ------------------------------------------------- domain block (best effort)
    def block_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        """Block the resolved domain IP (rule named SentinelNet-dom-<ip>).
        Best effort: CDN IPs are shared, so this may over-block on this host."""
        src, dst = validate_ip(src_ip), validate_ip(dst_ip)
        if self.dry_run:
            return True, f"would block {src} -> {dst} via netsh (dry-run)"
        name = f"{DOM_RULE_PREFIX}{dst}"
        ok, msg = run_cmd([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={name}", "dir=out", "action=block", f"remoteip={dst}",
        ])
        if not ok:
            return False, f"failed to add {name}: {msg}"
        return True, f"blocked {src} -> {dst} (netsh rule {name})"

    def unblock_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        src, dst = validate_ip(src_ip), validate_ip(dst_ip)
        name = f"{DOM_RULE_PREFIX}{dst}"
        if self.dry_run:
            return True, f"would remove rule {name} (dry-run)"
        ok, msg = run_cmd([
            "netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}",
        ])
        return (True, f"removed rule {name}") if ok else (False, msg)

    def block_doh(self, subnet: str) -> tuple[bool, str]:
        """Drop outbound TCP/853 (DoT) and UDP/443 (QUIC) from the subnet."""
        net = str(ipaddress.ip_network(subnet, strict=False))
        if self.dry_run:
            return True, f"would drop TCP/853 + UDP/443 from {net} (dry-run)"
        results, ok_all = [], True
        for tag, port, proto in (("tcp853", 853, "TCP"), ("udp443", 443, "UDP")):
            name = f"{DOH_RULE_PREFIX}{tag}"
            ok, msg = run_cmd([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={name}", "dir=out", "action=block",
                f"remoteip={net}", f"protocol={proto}", f"remoteport={port}",
            ])
            results.append(f"{proto}/{port}: {'ok' if ok else msg}")
            ok_all = ok_all and ok
        return ok_all, "; ".join(results)

    def unblock_doh(self, subnet: str) -> tuple[bool, str]:
        net = str(ipaddress.ip_network(subnet, strict=False))
        if self.dry_run:
            return True, f"would remove DoH/QUIC rules for {net} (dry-run)"
        ok_all = True
        for tag in ("tcp853", "udp443"):
            ok, msg = run_cmd([
                "netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={DOH_RULE_PREFIX}{tag}",
            ])
            ok_all = ok_all and ok
        return ok_all, "removed DoH/QUIC rules"
