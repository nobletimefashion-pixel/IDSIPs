"""Response adapter interface: the only code that may touch a firewall.

Where a block actually applies depends on the monitor's topology:

* passive - the backend watches a mirror/SPAN port or bridge tap. A rule on
  this host does NOT stop an attacker talking to a victim; isolation is
  *advisory* (state + audit + dashboard), and the policy must say so.
* inline  - the host carries the client traffic (ICS/NAT gateway, router).
  A rule here genuinely blocks the client (for traffic via this host).

Each adapter documents its own scope (see the module docstrings) and must
implement ``inline_effective()`` so the policy and UI can be honest.
"""
from __future__ import annotations

import abc
import ipaddress
import json
import logging
import subprocess
from pathlib import Path

log = logging.getLogger("sentinelnet.response")

RULE_PREFIX = "SentinelNet-"          # name prefix for Windows rules
IPTABLES_COMMENT = "sentinelnet"      # --comment tag for iptables rules
# Tags for domain-block rules (mechanism B fallback) and DoH/QUIC drops, so
# cleanup can tell them apart from host-isolation rules.
DOMAIN_COMMENT = "sentinelnet-domain"
DOH_COMMENT = "sentinelnet-doh"
DOM_RULE_PREFIX = "SentinelNet-dom-"  # Windows rule name prefix for domain IPs
DOH_RULE_PREFIX = "SentinelNet-doh-"  # Windows rule name prefix for DoH drops


class ResponseError(Exception):
    pass


def validate_ip(ip: str) -> str:
    """Parse strictly before it goes anywhere near a command line."""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError as e:
        raise ResponseError(f"invalid IP address: {ip!r}") from e


def run_cmd(args: list[str]) -> tuple[bool, str]:
    """Argument list only - never a concatenated shell string.

    Returns (ok, text) where text is the command's output on success
    (callers such as the residual/firewall probes parse it) or an
    operator-facing error reason on failure.
    """
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=20, check=False
        )
    except FileNotFoundError:
        return False, f"{args[0]} not found"
    except subprocess.TimeoutExpired:
        return False, f"{args[0]} timed out"
    except PermissionError:
        return False, f"permission denied running {args[0]} (elevated rights required)"
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()[:300]
        low = err.lower()
        if "permission denied" in low or "operation not permitted" in low:
            return False, (f"{args[0]} permission denied (elevated/root rights "
                           f"required): {err}")
        return False, f"{args[0]} exited {proc.returncode}: {err}"
    return True, (proc.stdout or "").strip()


class ResponseAdapter(abc.ABC):
    name = "base"

    def __init__(self, dry_run: bool = True, state_dir: str | Path | None = None):
        self.dry_run = dry_run
        # State file lists IPs this adapter has isolated. It lets cleanup
        # find and remove leftover rules even after a crash/restart.
        self.state_dir = Path(state_dir) if state_dir else None
        self._state_file = (self.state_dir / "isolation_state.json") if self.state_dir else None

    # ------------------------------------------------------------- lifecycle
    @abc.abstractmethod
    def isolate(self, ip: str) -> tuple[bool, str]:
        """Block the IP. Returns (applied, detail)."""

    @abc.abstractmethod
    def release(self, ip: str) -> tuple[bool, str]:
        """Remove the block."""

    def describe(self) -> str:
        mode = "dry-run" if self.dry_run else "LIVE"
        return f"{self.name} ({mode})"

    def set_state_dir(self, path: str | Path | None) -> None:
        """Re-point the isolation state file. Used by the simulation harness
        so its cleanup can never clear the LIVE adapter's recorded isolations."""
        self.state_dir = Path(path) if path else None
        self._state_file = (self.state_dir / "isolation_state.json") if self.state_dir else None

    # ------------------------------------------------------ topology honesty
    def inline_effective(self, topology: str = "auto",
                         monitored_subnet: str | None = None) -> tuple[bool, str]:
        """(is a rule here actually blocking client traffic?, why).

        topology: 'auto' | 'passive' | 'inline' from response.topology.
        monitored_subnet: capture.monitored_subnet when known - lets the
        'auto' implementations verify that THIS host is actually the
        gateway for the subnet the clients live on (the "admin PC hosts
        the hotspot" case). Optional for backward compatibility.
        """
        if self.dry_run:
            return False, "dry-run: nothing is actually blocked"
        return True, "LIVE isolation enabled"

    def residual_rules(self) -> list[str]:
        """IPs that still have an isolation rule on the host (empty = clean)."""
        return []

    # ------------------------------------------- domain block (best effort)
    def block_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        """Block traffic from src_ip to dst_ip (domain sinkhole fallback).
        Tagged rules only; reversible via unblock_dst."""
        return False, f"{self.name}: block_dst not supported"

    def unblock_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        return False, f"{self.name}: unblock_dst not supported"

    def block_doh(self, subnet: str) -> tuple[bool, str]:
        """Drop outbound TCP/853 (DoT) and UDP/443 (QUIC/DoH) from `subnet`."""
        return False, f"{self.name}: block_doh not supported"

    def unblock_doh(self, subnet: str) -> tuple[bool, str]:
        return False, f"{self.name}: unblock_doh not supported"

    def cleanup_all(self) -> tuple[bool, str]:
        """Remove every isolation rule this adapter created. Safe to repeat."""
        left = self.residual_rules()
        if not left:
            return True, "no residual isolation rules"
        ok = True
        details: list[str] = []
        for ip in left:
            applied, detail = self.release(ip)
            details.append(f"{ip}: {detail}")
            ok = ok and applied
        return ok, "; ".join(details)

    # ------------------------------------------------------------- state file
    def _record_isolation(self, ip: str) -> None:
        ips = self._read_state()
        if ip not in ips:
            ips.append(ip)
        self._write_state(ips)

    def _forget_isolation(self, ip: str) -> None:
        ips = self._read_state()
        if ip in ips:
            ips.remove(ip)
        self._write_state(ips)

    def _read_state(self) -> list[str]:
        if not self._state_file or not self._state_file.exists():
            return []
        try:
            data = json.loads(self._state_file.read_text(encoding="utf-8"))
            return [str(x) for x in data.get("isolated", [])]
        except (json.JSONDecodeError, OSError):
            return []

    def _write_state(self, ips: list[str]) -> None:
        if not self._state_file:
            return
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)  # type: ignore[union-attr]
            self._state_file.write_text(
                json.dumps({"isolated": sorted(set(ips))}, indent=2),
                encoding="utf-8",
            )
        except OSError as e:
            log.warning("cannot write isolation state: %s", e)


def build_adapter(name: str, dry_run: bool,
                  state_dir: str | Path | None = None) -> ResponseAdapter:
    from .linux_nft import LinuxNftAdapter
    from .noop_dry_run import NoopAdapter
    from .windows_firewall import WindowsFirewallAdapter

    adapters = {
        "noop": NoopAdapter,
        "linux_nft": LinuxNftAdapter,
        "windows_firewall": WindowsFirewallAdapter,
    }
    return adapters.get(name, NoopAdapter)(dry_run=dry_run, state_dir=state_dir)
