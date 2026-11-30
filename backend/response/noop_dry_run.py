"""noop adapter: logs what it WOULD do, blocks nothing. Shipped default.

Cross-platform safe: on any OS, with or without privileges, the policy
state (incident, host status, TTL, audit) still works - only the actual
firewall action is a no-op.
"""
from __future__ import annotations

import logging

from .base import ResponseAdapter, validate_ip

log = logging.getLogger("sentinelnet.response")


class NoopAdapter(ResponseAdapter):
    name = "noop"

    def isolate(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        log.info("noop adapter: would isolate %s", ip)
        return True, f"noop: logged isolate {ip} (nothing blocked)"

    def release(self, ip: str) -> tuple[bool, str]:
        ip = validate_ip(ip)
        log.info("noop adapter: would release %s", ip)
        return True, f"noop: logged release {ip}"

    def inline_effective(self, topology: str = "auto",
                         monitored_subnet: str | None = None) -> tuple[bool, str]:
        if self.dry_run:
            return False, "dry-run: nothing is actually blocked"
        return False, ("noop adapter: blocks nothing by design - incident state "
                       "and TTL still apply")

    def residual_rules(self) -> list[str]:
        return []

    def cleanup_all(self) -> tuple[bool, str]:
        return True, "noop adapter: no firewall rules to clean up"

    def block_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        src_ip = validate_ip(src_ip)
        dst_ip = validate_ip(dst_ip)
        log.info("noop adapter: would block %s -> %s", src_ip, dst_ip)
        return True, f"noop: logged block {src_ip} -> {dst_ip}"

    def unblock_dst(self, src_ip: str, dst_ip: str) -> tuple[bool, str]:
        return True, "noop: logged unblock"

    def block_doh(self, subnet: str) -> tuple[bool, str]:
        log.info("noop adapter: would drop DoT/QUIC from %s", subnet)
        return True, f"noop: logged DoH/QUIC drop for {subnet}"

    def unblock_doh(self, subnet: str) -> tuple[bool, str]:
        return True, "noop: logged DoH/QUIC unblock"
