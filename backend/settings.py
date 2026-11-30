"""Loads and validates config.yaml (single source of truth)."""
from __future__ import annotations

import ipaddress
import os
import sys
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

RANGES = {"1h": 3600, "6h": 6 * 3600, "24h": 24 * 3600, "7d": 7 * 24 * 3600}


def detect_platform() -> str:
    """Best-effort OS detection: 'windows' or 'linux' (everything else -> linux,
    the more conservative choice for path/capture defaults)."""
    return "windows" if sys.platform.startswith("win") else "linux"


class CaptureCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    interface: str = "eth0"
    tshark_path: str = "tshark"
    capture_filter: str = "tcp or udp"
    idle_timeout_s: float = 10.0
    active_timeout_s: float = 60.0
    monitored_subnet: str = "10.0.0.0/24"
    max_open_flows: int = 50000

    @field_validator("monitored_subnet")
    @classmethod
    def _valid_net(cls, v: str) -> str:
        ipaddress.ip_network(v, strict=False)
        return v


class SuricataCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    eve_path: str = "/var/log/suricata/eve.json"
    stale_after_s: float = 120.0


class ModelCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    type: str = "random_forest"
    path: str = "../models/random_forest.pkl"
    meta_path: str = "../models/model_meta.json"
    benign_label: str = "BENIGN"


class ThresholdsCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    alert: float = 0.60
    isolate: float = 0.85

    @field_validator("alert", "isolate")
    @classmethod
    def _in_range(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError("thresholds must be between 0 and 1")
        return v

    @model_validator(mode="after")
    def _ordered(self) -> "ThresholdsCfg":
        if self.alert >= self.isolate:
            raise ValueError("thresholds.alert must be below thresholds.isolate")
        return self


class PolicyCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    min_flagged_flows: int = 3
    window_s: float = 60.0


class ResponseCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    adapter: Literal["noop", "linux_nft", "windows_firewall"] = "noop"
    dry_run: bool = True
    isolation_ttl_min: int = 30
    # Where the monitor sits relative to the client traffic:
    #   auto   - the adapter decides (e.g. linux_nft checks ip_forward)
    #   passive- mirror/SPAN or bridge tap: a firewall rule on this host does
    #            NOT stop client<->victim traffic; isolation is advisory
    #   inline - this host carries the client traffic (NAT/ICS gateway, router)
    topology: Literal["auto", "passive", "inline"] = "auto"
    whitelist: list[str] = Field(default_factory=list)

    @field_validator("whitelist")
    @classmethod
    def _valid_ips(cls, v: list[str]) -> list[str]:
        for ip in v:
            ipaddress.ip_address(ip)
        return v

    @field_validator("isolation_ttl_min")
    @classmethod
    def _positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("isolation_ttl_min must be positive")
        return v


class DomainBlockCfg(BaseModel):
    """Domain blocklist enforcement (DNS sinkhole + dynamic IP block fallback).

    Disabled by default; when enabled the sinkhole answers blocked names with
    0.0.0.0. dry_run never changes system DNS or the firewall - the sinkhole
    itself is a harmless userspace UDP server.
    """
    model_config = ConfigDict(extra="ignore")
    enabled: bool = False
    dns_listen: str = "auto"          # "auto" or a specific local IP
    upstream: str = "1.1.1.1"         # resolver for non-blocked names
    block_dot_doh: bool = True        # drop outbound TCP/853 + UDP/443 (not in dry-run)

    @field_validator("dns_listen")
    @classmethod
    def _listen(cls, v: str) -> str:
        if v != "auto":
            ipaddress.ip_address(v)
        return v

    @field_validator("upstream")
    @classmethod
    def _upstream(cls, v: str) -> str:
        ipaddress.ip_address(v)
        return v


class DirectoryCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    provider: Literal["mock", "ldap", "winevent"] = "mock"


class DatabaseCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    path: str = "data/sentinelnet.db"
    retention_days: int = 30


class ServerCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    host: str = "127.0.0.1"
    port: int = 8080
    api_token: str = ""


class NotificationsCfg(BaseModel):
    model_config = ConfigDict(extra="ignore")
    webhook_url: str = ""


class UiCfg(BaseModel):
    """Dashboard appearance (served to the frontend via /api/settings)."""
    model_config = ConfigDict(extra="ignore")
    theme: Literal["light", "hacker"] = "light"
    native_window: bool = True  # open the dashboard in a native OS window


class BootstrapAssetCfg(BaseModel):
    """One remote file the bootstrapper fetches before the app starts."""
    model_config = ConfigDict(extra="ignore")
    url: str
    dest: str                      # relative to config.yaml, e.g. models/rules.zip
    sha256: str = ""               # optional integrity check
    extract: bool = False          # unpack zip/tar after download
    extract_to: str = ""           # subdir for extraction (default: dest stem)

    @field_validator("url")
    @classmethod
    def _valid_url(cls, v: str) -> str:
        if not v.startswith(("http://", "https://", "file://")):
            raise ValueError("asset url must be http(s):// or file://")
        return v


class BootstrapCfg(BaseModel):
    """Startup splash/bootstrapper behaviour (bootstrap.py)."""
    model_config = ConfigDict(extra="ignore")
    enabled: bool = True           # show the splash; --no-splash skips it
    auto_install_deps: bool = True # let pip install missing requirements
    auto_install_tools: bool = True  # let setup fetch/install tshark, Suricata, rules
    auto_start: bool = True        # begin setup immediately on window open
    # Installer URLs; empty string = pinned default in backend/bootstrap.py
    wireshark_url: str = ""
    suricata_url: str = ""
    rules_url: str = ""
    assets: list[BootstrapAssetCfg] = Field(default_factory=list)

    @field_validator("wireshark_url", "suricata_url", "rules_url")
    @classmethod
    def _valid_url(cls, v: str) -> str:
        if v and not v.startswith(("http://", "https://", "file://")):
            raise ValueError("tool url must be http(s):// or file:// (or empty)")
        return v


class Settings(BaseModel):
    """Validated configuration. `config_path`/`base_dir` are runtime-only."""

    model_config = ConfigDict(extra="ignore")

    platform: Literal["auto", "linux", "windows"] = "auto"
    capture: CaptureCfg = Field(default_factory=CaptureCfg)
    suricata: SuricataCfg = Field(default_factory=SuricataCfg)
    model: ModelCfg = Field(default_factory=ModelCfg)
    thresholds: ThresholdsCfg = Field(default_factory=ThresholdsCfg)
    policy: PolicyCfg = Field(default_factory=PolicyCfg)
    response: ResponseCfg = Field(default_factory=ResponseCfg)
    domain_block: DomainBlockCfg = Field(default_factory=DomainBlockCfg)
    directory: DirectoryCfg = Field(default_factory=DirectoryCfg)
    database: DatabaseCfg = Field(default_factory=DatabaseCfg)
    server: ServerCfg = Field(default_factory=ServerCfg)
    notifications: NotificationsCfg = Field(default_factory=NotificationsCfg)
    bootstrap: BootstrapCfg = Field(default_factory=BootstrapCfg)
    ui: UiCfg = Field(default_factory=UiCfg)

    config_path: Path | None = None
    base_dir: Path | None = None

    @model_validator(mode="after")
    def _resolve_platform(self) -> "Settings":
        """platform: auto (or missing) -> detected from the running OS."""
        if self.platform == "auto":
            self.platform = detect_platform()
        return self

    # ------------------------------------------------------------------ load
    @classmethod
    def load(cls, path: str | Path) -> "Settings":
        p = Path(path).resolve()
        if not p.exists():
            raise FileNotFoundError(f"config file not found: {p}")
        raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            raise ValueError(f"{p} must contain a YAML mapping")
        s = cls.model_validate(raw)
        s.config_path = p
        s.base_dir = p.parent
        s._apply_env()
        return s

    def _apply_env(self) -> None:
        tok = os.environ.get("SENTINELNET_API_TOKEN")
        if tok is not None:
            self.server.api_token = tok
        wh = os.environ.get("SENTINELNET_WEBHOOK_URL")
        if wh is not None:
            self.notifications.webhook_url = wh
        iface = os.environ.get("SENTINELNET_INTERFACE")
        if iface:
            self.capture.interface = iface
        subnet = os.environ.get("SENTINELNET_SUBNET")
        if subnet:
            self.capture.monitored_subnet = subnet

    # ----------------------------------------------------------------- paths
    def resolve(self, p: str | Path) -> Path:
        pp = Path(p)
        if pp.is_absolute():
            return pp
        base = self.base_dir or Path.cwd()
        return (base / pp).resolve()

    @property
    def model_path(self) -> Path:
        return self.resolve(self.model.path)

    @property
    def model_meta_path(self) -> Path:
        return self.resolve(self.model.meta_path)

    @property
    def db_path(self) -> Path:
        return self.resolve(self.database.path)

    @property
    def eve_path(self) -> Path:
        return self.resolve(self.suricata.eve_path)

    @property
    def monitored_network(self) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
        return ipaddress.ip_network(self.capture.monitored_subnet, strict=False)

    def in_monitored_subnet(self, ip: str) -> bool:
        try:
            return ipaddress.ip_address(ip) in self.monitored_network
        except ValueError:
            return False

    # ------------------------------------------------------------------ save
    def save_values(self, updates: dict[str, Any]) -> "Settings":
        """Deep-merge `updates` into config.yaml, validate, and return the new Settings.

        Only whitelisted keys are accepted; secrets are never written from here.
        """
        allowed = {
            "thresholds": {"alert", "isolate"},
            "response": {"whitelist", "dry_run", "isolation_ttl_min", "adapter",
                         "topology"},
            "policy": {"min_flagged_flows", "window_s"},
            "notifications": {"webhook_url"},
            "capture": {"interface", "monitored_subnet", "tshark_path"},
            "suricata": {"eve_path"},
            "ui": {"theme", "native_window"},
        }
        if not self.config_path:
            raise RuntimeError("settings were not loaded from a file")
        clean: dict[str, Any] = {}
        for section, values in updates.items():
            if section not in allowed:
                raise ValueError(f"settings section not editable: {section}")
            for k, v in (values or {}).items():
                if k not in allowed[section]:
                    raise ValueError(f"settings key not editable: {section}.{k}")
                clean.setdefault(section, {})[k] = v

        raw = yaml.safe_load(self.config_path.read_text(encoding="utf-8")) or {}
        for section, values in clean.items():
            raw.setdefault(section, {}).update(values)
        # validate the merged document before writing anything
        Settings.model_validate(raw)
        self.config_path.write_text(
            yaml.safe_dump(raw, sort_keys=False, default_flow_style=False),
            encoding="utf-8",
        )
        # update THIS object in place so existing references stay valid
        fresh = Settings.load(self.config_path)
        for field in Settings.model_fields:
            if field in ("config_path", "base_dir"):
                continue
            setattr(self, field, getattr(fresh, field))
        return self


def range_seconds(rng: str) -> int:
    if rng not in RANGES:
        raise ValueError(f"unknown range '{rng}' (expected one of {sorted(RANGES)})")
    return RANGES[rng]
