"""Linux firewall adapter (iptables - nftables backend on modern kernels).

Scope of the block, per table:
  INPUT    - packets addressed TO this host
  OUTPUT   - packets sent FROM this host
  FORWARD  - transit traffic (only meaningful when the host is a gateway
             with ip_forward=1; this is what actually cuts a NAT/bridge
             client off)

Where the block applies:
  * passive monitor (mirror/SPAN, ip_forward=0): INPUT/OUTPUT rules affect
    only traffic to/from this host - the client keeps talking to everyone
    else. Isolation here is ADVISORY; the policy says so in every audit.
  * inline host (NAT/ICS/bridge gateway, ip_forward=1): FORWARD rules put
    this host in the client's traffic path, so a rule genuinely isolates
    the client for routed traffic.

Requires root (or CAP_NET_ADMIN). All commands are argument lists and
every rule carries a --comment "sentinelnet" tag so cleanup removes ONLY
rules this tool created - never a pre-existing DROP rule.
"""
from __future__ import annotations

import ipaddress
import logging
import time
from pathlib import Path

from .base import (DOH_COMMENT, DOMAIN_COMMENT, IPTABLES_COMMENT,
                   ResponseAdapter, run_cmd, validate_ip)

log = logging.getLogger("sentinelnet.response")

TABLES = ("INPUT", "OUTPUT", "FORWARD")

# cache for local-address enumeration (health/policy poll inline_effective
# often; `ip addr` must not run on every poll)
_ADDR_CACHE: list = [0.0, None]
_ADDR_CACHE_TTL_S = 30.0


def ip_forward_enabled() -> bool:
    """True when this host routes traffic for other hosts (NAT/gateway)."""
    for p in (Path("/proc/sys/net/ipv4/ip_forward"),
              Path("/proc/sys/net/ipv6/conf/all/forwarding")):
        try:
            if p.read_text(encoding="utf-8").strip() in ("1", "yes"):
                return True
        except OSError:
            continue
    return False


def local_ipv4_addresses() -> set[str] | None:
    """This host's IPv4 addresses via `ip -4 -o addr show` (cached 30s), or
    None when the probe is impossible (no iproute2)."""
    now = time.time()
    if now - _ADDR_CACHE[0] < _ADDR_CACHE_TTL_S:
        return _ADDR_CACHE[1]
    addrs: set[str] | None = None
    ok, out = run_cmd(["ip", "-4", "-o", "addr", "show"])
    if ok:
        addrs = set()
        for line in out.splitlines():
            # "2: wlan0    inet 192.168.137.1/24 brd ..."
            parts = line.split()
            if "inet" in parts:
                try:
                    tok = parts[parts.index("inet") + 1]
                    ipaddress.ip_address(tok.split("/", 1)[0])
                    addrs.add(tok.split("/", 1)[0])
                except (ValueError, IndexError):
                    continue
    _ADDR_CACHE[0] = now
    _ADDR_CACHE[1] = addrs
    return addrs


def _holds_subnet(monitored_subnet: str) -> tuple[bool, list[str]]:
    """(does this host hold an address in the subnet?, those addresses)."""
    try:
        net = ipaddress.ip_network(monitored_subnet, strict=False)
    except ValueError:
        return False, []
    addrs = local_ipv4_addresses()
    if addrs is None:
        return False, []
    mine = sorted(a for a in addrs if ipaddress.ip_address(a) in net)
    return bool(mine), mine


def _ip_of(tok: str) -> str | None:
    """Bare IP from a `-S` token ('192.168.137.10' or 'x/32'), else None.

    The kernel normalizes `-s <ip>` to `-s <ip>/32` in `iptables -S` output,
    so residual detection must strip the mask or it misses every real rule."""
    base = tok.split("/", 1)[0]
    return base if _is_ip(base) else None


def _is_ip(tok: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(tok)
        return True
    except ValueError:
        return False


def _rule_args(table: str, ip: str, verb: str, position: int | None = None) -> list[str]:
    """Rule spec for add (-I) and delete (-D).

    ``iptables -D`` on the nftables backend rejects a rule spec combined with
    a position number ("Illegal option --source"), so deletion is ALWAYS done
    by spec - the caller loops to remove every tagged copy of the rule.
    """
    flag = "-s" if table in ("INPUT", "FORWARD") else "-d"
    args = ["iptables", verb, table]
    if verb == "-I" and position is not None:
        args.append(str(position))
    return args + [flag, ip, "-m", "comment", "--comment", IPTABLES_COMMENT, "-j", "DROP"]


class LinuxNftAdapter(ResponseAdapter):
    name = "linux_nft"

    # ------------------------------------------------------------ rule build
    def isolate(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        if self.dry_run:
            return True, f"would block {ip} via iptables (dry-run)"
        results = []
        for table in TABLES:
            ok, msg = run_cmd(_rule_args(table, ip, "-I", position=1))
            results.append(f"{table}: {'ok' if ok else msg}")
            if not ok:
                # a missing FORWARD table/permission must not leave INPUT
                # half-applied - roll back what we just added
                for t in TABLES:
                    run_cmd(_rule_args(t, ip, "-D"))
                return False, f"failed to block {ip} - {'; '.join(results)}"
        self._record_isolation(ip)
        mode = "inline (FORWARD rules active, ip_forward=1)" if ip_forward_enabled() \
            else "host-only (INPUT/OUTPUT; host is not forwarding)"
        return True, f"blocked {ip} (iptables) - {mode}"

    def release(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        if self.dry_run:
            self._forget_isolation(ip)
            return True, f"would unblock {ip} via iptables (dry-run)"
        # delete by spec, not by position: on the nftables backend
        # `iptables -D <chain> 1 -s <ip> ...` is rejected ("Illegal option"),
        # so positional deletes would silently leave the rules in place
        for table in TABLES:
            for _ in range(5):  # remove every tagged copy of the rule
                ok, _msg = run_cmd(_rule_args(table, ip, "-D"))
                if not ok:
                    break
        # verify - never report a release as applied when rules survive
        left = [t for t in TABLES if ip in self._table_ips(t)]
        if left:
            return False, (f"unblock FAILED for {ip}: tagged rules still present "
                           f"on {'/'.join(left)} (check for manual copies)")
        self._forget_isolation(ip)
        return True, f"unblocked {ip} (verified: no tagged rules remain)"

    # ------------------------------------------------------------ residual
    def _table_ips(self, table: str) -> set[str]:
        """Tagged DROP IPs present on one chain (kernel normalizes to /32)."""
        ips: set[str] = set()
        ok, out = run_cmd(["iptables", "-S", table])
        if not ok:
            return ips
        for line in out.splitlines():
            if f"comment {IPTABLES_COMMENT}" in line and "DROP" in line:
                for tok in line.split():
                    ip = _ip_of(tok)
                    if ip:
                        ips.add(ip)
        return ips

    def _tagged_ips(self) -> list[str]:
        """IPs that currently have a sentinelnet-tagged DROP rule anywhere."""
        ips: set[str] = set()
        for table in TABLES:
            ips |= self._table_ips(table)
        return sorted(ips)

    def residual_rules(self) -> list[str]:
        if self.dry_run:
            return self._read_state()
        found = self._tagged_ips()
        # union with the state file: rules may exist in chains -S can't show
        # without privileges
        return sorted(set(found) | set(self._read_state()))

    def cleanup_all(self) -> tuple[bool, str]:
        if self.dry_run:
            self._write_state([])
            return True, "dry-run: no rules to clean up (state cleared)"
        left = self.residual_rules()
        if not left:
            self._write_state([])
            return True, "no residual isolation rules"
        ok = True
        details: list[str] = []
        for ip in left:
            applied, detail = self.release(ip)
            details.append(f"{ip}: {detail}")
            ok = ok and applied
        self._write_state([])
        return ok, "; ".join(details)

    # ------------------------------------------------------------ topology
    def inline_effective(self, topology: str = "auto",
                         monitored_subnet: str | None = None) -> tuple[bool, str]:
        if self.dry_run:
            return False, "dry-run: nothing is actually blocked"
        if topology == "passive":
            return False, ("passive monitor: INPUT/OUTPUT rules only affect traffic "
                           "to/from this host - the client is NOT actually cut off; "
                           "isolation is advisory (state, TTL, audit)")
        if topology == "inline":
            return True, ("inline: this host carries the client traffic "
                          "(NAT/ICS/bridge/Wi-Fi hotspot gateway) - rules block it")
        # auto: ask the kernel, and if a monitored subnet is known, verify
        # this host actually holds an address in it (gateway check - the
        # "admin PC hosts the hotspot" case: the client's default route
        # points here, so FORWARD rules genuinely reach the client)
        fwd = ip_forward_enabled()
        if monitored_subnet:
            holds, mine = _holds_subnet(monitored_subnet)
            if not holds:
                if fwd:
                    return False, (f"advisory: this host is forwarding "
                                   f"(ip_forward=1) but holds no address in "
                                   f"{monitored_subnet} - the monitored clients "
                                   f"do not route through it (e.g. a phone-hosted "
                                   f"hotspot); rules only affect this host's own "
                                   f"traffic. Set response.topology explicitly to "
                                   f"override")
                return False, ("auto-detected passive: ip_forward=0 and no local "
                               f"address in {monitored_subnet} - isolation is "
                               "advisory (state, TTL, audit)")
            if fwd:
                return True, (f"auto-detected inline (hotspot/NAT gateway): "
                              f"ip_forward=1 and this host holds {', '.join(mine[:2])} "
                              f"in {monitored_subnet} - FORWARD rules cut those "
                              f"clients off")
            return False, (f"advisory: this host holds {', '.join(mine[:2])} in "
                           f"{monitored_subnet} (clients' gateway) but ip_forward=0 "
                           f"- they cannot route through it yet. Enable "
                           f"sysctl net.ipv4.ip_forward=1 + MASQUERADE/FORWARD "
                           f"ACCEPT, then isolation becomes effective. Set "
                           f"response.topology: inline to assert it")
        if fwd:
            return True, ("auto-detected inline: ip_forward=1, FORWARD rules "
                          "cut client traffic via this host")
        return False, ("auto-detected passive: ip_forward=0, this host is not routing "
                       "- rules only affect traffic to/from this host; isolation is "
                       "advisory")

    # ------------------------------------------------- domain block (best effort)
    def _dst_rule_args(self, src: str, dst: str, verb: str) -> list[str]:
        """FORWARD drop from src to dst, tagged sentinelnet-domain.
        Deletion is by spec (positional -D is rejected on the nft backend)."""
        return ["iptables", verb, "FORWARD", "-s", src, "-d", dst,
                "-m", "comment", "--comment", DOMAIN_COMMENT, "-j", "DROP"]

    def block_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        src, dst = validate_ip(src_ip), validate_ip(dst_ip)
        if self.dry_run:
            return True, f"would block {src} -> {dst} via iptables (dry-run)"
        args = self._dst_rule_args(src, dst, "-I")
        args.insert(2, "1")  # -I FORWARD 1 ...
        ok, msg = run_cmd(args)
        if not ok:
            return False, f"failed to block {src}->{dst}: {msg}"
        return True, f"blocked {src} -> {dst} (iptables FORWARD, tagged {DOMAIN_COMMENT})"

    def unblock_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        src, dst = validate_ip(src_ip), validate_ip(dst_ip)
        if self.dry_run:
            return True, f"would unblock {src} -> {dst} (dry-run)"
        for _ in range(5):
            ok, _msg = run_cmd(self._dst_rule_args(src, dst, "-D"))
            if not ok:
                break
        return True, f"removed tagged {src}->{dst} rules"

    def _doh_rule_args(self, net: str, proto: str, port: int, verb: str) -> list[str]:
        return ["iptables", verb, "FORWARD", "-s", net, "-p", proto,
                "--dport", str(port), "-m", "comment", "--comment",
                DOH_COMMENT, "-j", "DROP"]

    def block_doh(self, subnet: str) -> tuple[bool, str]:
        """Drop outbound TCP/853 (DoT) and UDP/443 (QUIC) from the subnet."""
        net = str(ipaddress.ip_network(subnet, strict=False))
        if self.dry_run:
            return True, f"would drop TCP/853 + UDP/443 from {net} (dry-run)"
        results = []
        ok_all = True
        for proto, port in (("tcp", 853), ("udp", 443)):
            args = self._doh_rule_args(net, proto, port, "-I")
            args.insert(2, "1")
            ok, msg = run_cmd(args)
            results.append(f"{proto}/{port}: {'ok' if ok else msg}")
            ok_all = ok_all and ok
        return ok_all, "; ".join(results)

    def unblock_doh(self, subnet: str) -> tuple[bool, str]:
        net = str(ipaddress.ip_network(subnet, strict=False))
        if self.dry_run:
            return True, f"would remove DoH/QUIC drops for {net} (dry-run)"
        for proto, port in (("tcp", 853), ("udp", 443)):
            for _ in range(5):
                ok, _msg = run_cmd(self._doh_rule_args(net, proto, port, "-D"))
                if not ok:
                    break
        return True, f"removed tagged DoH/QUIC drop rules for {net}"
