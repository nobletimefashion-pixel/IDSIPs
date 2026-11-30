"""Blocklist storage: normalization, subdomain matching, scope rules."""
from __future__ import annotations

import pytest

from backend.db import Database, domain_matches, normalize_domain


# ------------------------------------------------------------- normalize_domain
def test_normalize_lowercases_and_strips():
    assert normalize_domain("  WWW.Example.COM. ") == "example.com"
    assert normalize_domain("Example.ORG") == "example.org"
    assert normalize_domain("a.b.example.net") == "a.b.example.net"


@pytest.mark.parametrize("bad", [
    "", "   ", "not a domain", "-bad.com", "bad-.com", "a..b.com",
    "x" * 300, "under_score.com", "exa mple.com", None, 42,
])
def test_normalize_rejects_invalid(bad):
    with pytest.raises(ValueError):
        normalize_domain(bad)


def test_normalize_accepts_edge_cases():
    assert normalize_domain("a-b.example.co.uk") == "a-b.example.co.uk"
    assert normalize_domain("x.y") == "x.y"
    assert normalize_domain("1.2.3.4") == "1.2.3.4"   # all-numeric labels allowed
    assert len(normalize_domain("a" * 60 + ".com")) <= 253


# ------------------------------------------------------------- domain_matches
def test_domain_matches_includes_subdomains():
    assert domain_matches("example.com", "example.com")
    assert domain_matches("example.com", "a.example.com")
    assert domain_matches("example.com", "deep.a.example.com")
    assert domain_matches("example.com", "EXAMPLE.com.")
    assert not domain_matches("example.com", "notexample.com")
    assert not domain_matches("example.com", "example.com.evil.org")
    assert not domain_matches("ample.com", "example.com")


# ------------------------------------------------------------- db methods
@pytest.fixture
def bdb(tmp_path):
    d = Database(tmp_path / "b.db")
    yield d
    d.close()


def test_add_and_list_blocks(bdb: Database):
    bdb.add_block("Example.com", added_by="analyst", reason="phishing")
    bdb.add_block("ads.example.net", scope="10.0.0.50", added_by="analyst")
    rows = bdb.list_blocks()
    assert len(rows) == 2
    by_key = {(r["domain"], r["scope"]): r for r in rows}
    assert ("example.com", "all") in by_key
    assert ("ads.example.net", "10.0.0.50") in by_key
    assert by_key[("example.com", "all")]["reason"] == "phishing"
    assert by_key[("example.com", "all")]["added_by"] == "analyst"


def test_add_block_normalizes_www_and_case(bdb: Database):
    bdb.add_block("WWW.Example.COM.")
    assert bdb.list_blocks()[0]["domain"] == "example.com"


def test_add_block_rejects_invalid(bdb: Database):
    with pytest.raises(ValueError):
        bdb.add_block("not a domain")
    with pytest.raises(ValueError):
        bdb.add_block("ok.com", scope="not-an-ip")
    assert bdb.list_blocks() == []


def test_remove_block(bdb: Database):
    bdb.add_block("example.com")
    assert bdb.is_blocked("example.com")
    assert bdb.remove_block("example.com") is True
    assert bdb.remove_block("example.com") is False
    assert not bdb.is_blocked("example.com")
    # removing with www./case still matches the stored normalized form
    bdb.add_block("Example.org")
    assert bdb.remove_block("www.example.org.") is True


def test_is_blocked_scopes(bdb: Database):
    bdb.add_block("all-scope.com", scope="all")
    bdb.add_block("client-scope.com", scope="10.0.0.50")
    assert bdb.is_blocked("all-scope.com", "10.0.0.99")
    assert bdb.is_blocked("www.all-scope.com", None)
    assert bdb.is_blocked("client-scope.com", "10.0.0.50")
    assert not bdb.is_blocked("client-scope.com", "10.0.0.99")
    assert not bdb.is_blocked("sub.client-scope.com", "10.0.0.99")
    assert bdb.is_blocked("sub.client-scope.com", "10.0.0.50")
    assert not bdb.is_blocked("unrelated.org", "10.0.0.50")


def test_is_blocked_bad_query_is_false(bdb: Database):
    bdb.add_block("example.com")
    assert bdb.is_blocked("not a domain") is False
    assert bdb.is_blocked("") is False


def test_add_block_upserts(bdb: Database):
    bdb.add_block("example.com", reason="old")
    bdb.add_block("example.com", reason="new", added_by="analyst2")
    rows = [r for r in bdb.list_blocks() if r["domain"] == "example.com"]
    assert len(rows) == 1
    assert rows[0]["reason"] == "new"
    assert rows[0]["added_by"] == "analyst2"
