from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.db import Database            # noqa: E402
from backend.policy import PolicyEngine    # noqa: E402
from backend.response.base import build_adapter  # noqa: E402
from backend.settings import Settings      # noqa: E402


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    s = Settings()
    s.base_dir = tmp_path
    s.database.path = str(tmp_path / "test.db")
    s.notifications.webhook_url = ""      # never hit the network in tests
    s.response.whitelist = ["10.0.0.1", "10.0.0.2"]  # config.yaml default
    return s


@pytest.fixture
def db(settings: Settings):
    d = Database(settings.db_path,
                 alert_threshold=settings.thresholds.alert)
    yield d
    d.close()


@pytest.fixture
def policy(settings: Settings, db: Database) -> PolicyEngine:
    adapter = build_adapter(settings.response.adapter, settings.response.dry_run)
    return PolicyEngine(settings, db, adapter)
