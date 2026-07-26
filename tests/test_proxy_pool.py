"""Tests for the unified proxy pool, fetcher, validator, router and file manager.

All network access is mocked so the tests are deterministic and fast.
"""
from __future__ import annotations

import json
import types
from unittest import mock

import pytest

from darkbrute.proxy_pool import (
    BUILTIN_SOURCES,
    ProxyEntry,
    ProxyFetcher,
    ProxyPool,
    ProxyRouteError,
    ProxyRouter,
    ProxySource,
    ProxySourceManager,
    ProxyValidator,
    VALID_PROTOCOLS,
)
from darkbrute.proxy_file import ProxyFileManager, ProxyFilePool


# ---------------------------------------------------------------------------
# ProxyEntry.parse
# ---------------------------------------------------------------------------

class TestProxyEntry:
    @pytest.mark.parametrize("raw,proto,host,port", [
        ("1.2.3.4:8080", "http", "1.2.3.4", 8080),
        ("socks5://10.0.0.1:1080", "socks5", "10.0.0.1", 1080),
        ("http://203.174.15.83:8080", "http", "203.174.15.83", 8080),
        ('  "9.9.9.9:53", ', "http", "9.9.9.9", 53),
        ("example.com:80", "http", "example.com", 80),
    ])
    def test_parse_valid(self, raw, proto, host, port):
        e = ProxyEntry.parse(raw, protocol="http", source="s")
        assert e is not None
        assert e.protocol == proto
        assert e.host == host
        assert e.port == port
        assert e.source == "s"

    @pytest.mark.parametrize("raw", [
        "", "not a proxy", "256.1.1.1:80", "1.2.3.4:99999", "1.2.3.4:0",
        "1.2.3.4", ":8080", "# comment",
    ])
    def test_parse_invalid(self, raw):
        assert ProxyEntry.parse(raw) is None

    def test_to_requests_proxies_uses_http_scheme_for_https_key(self):
        """Regression: the validator used to set https:// as the proxy URL
        which does not work. Both keys must point at an http(s)/socks URL."""
        e = ProxyEntry.parse("1.2.3.4:8080")
        proxies = e.to_requests_proxies()
        assert proxies["http"] == "http://1.2.3.4:8080"
        # The https *key* must NOT carry an https:// proxy URL.
        assert proxies["https"] == "http://1.2.3.4:8080"
        assert not proxies["https"].startswith("https://")

    def test_to_requests_proxies_socks(self):
        e = ProxyEntry.parse("socks5://1.2.3.4:1080")
        proxies = e.to_requests_proxies()
        assert proxies["http"] == "socks5://1.2.3.4:1080"
        assert proxies["https"] == "socks5://1.2.3.4:1080"

    def test_dedup_key(self):
        a = ProxyEntry.parse("1.2.3.4:80")
        b = ProxyEntry.parse("http://1.2.3.4:80")
        assert a.key == b.key
        c = ProxyEntry.parse("socks5://1.2.3.4:80")
        assert a.key != c.key

    def test_address(self):
        assert ProxyEntry.parse("1.2.3.4:80").address == "http://1.2.3.4:80"


# ---------------------------------------------------------------------------
# ProxySourceManager
# ---------------------------------------------------------------------------

class TestSourceManager:
    def test_add_remove_toggle(self, tmp_path):
        p = tmp_path / "sources.json"
        mgr = ProxySourceManager(str(p))
        assert mgr.add_source("X", "https://x/p.txt", "text", "http", "d")
        assert any(s.name == "X" for s in mgr.sources)
        # Duplicate name rejected.
        assert mgr.add_source("X", "https://x/p.txt") is False
        assert mgr.toggle_source("X") is True
        x = next(s for s in mgr.sources if s.name == "X")
        assert x.enabled is False
        assert mgr.remove_source("X") is True
        assert not any(s.name == "X" for s in mgr.sources)
        # Removing again returns False.
        assert mgr.remove_source("X") is False

    def test_persisted_to_disk(self, tmp_path):
        p = tmp_path / "sources.json"
        ProxySourceManager(str(p)).add_source("Y", "https://y/p.txt")
        data = json.loads(p.read_text())
        assert any(s["name"] == "Y" for s in data["sources"])

    def test_protocol_normalised(self, tmp_path):
        mgr = ProxySourceManager(str(tmp_path / "s.json"))
        assert mgr.add_source("Z", "https://z", "WEIRD", "SOCKS5")
        z = next(s for s in mgr.sources if s.name == "Z")
        # Unknown type falls back to text; protocol lower-cased & accepted.
        assert z.type == "text"
        assert z.protocol == "socks5"

    def test_builtin_sources_have_protocol(self):
        for s in BUILTIN_SOURCES:
            assert s.protocol in VALID_PROTOCOLS


# ---------------------------------------------------------------------------
# ProxyFetcher parsing
# ---------------------------------------------------------------------------

class TestFetcher:
    def _mgr(self, tmp_path, sources):
        p = tmp_path / "s.json"
        p.write_text(json.dumps({"sources": [s.to_dict() for s in sources]}))
        return ProxySourceManager(str(p))

    def test_parse_text(self, tmp_path):
        src = ProxySource("t", "https://t", "text", "http")
        mgr = self._mgr(tmp_path, [src])
        f = ProxyFetcher(mgr)
        text = "1.1.1.1:80\n2.2.2.2:8080\n# comment\nbad line\nsocks5://3.3.3.3:1080\n"
        entries = f._parse_text(text, "http", "t")
        assert [e.address for e in entries] == [
            "http://1.1.1.1:80", "http://2.2.2.2:8080", "socks5://3.3.3.3:1080",
        ]
        assert all(e.source == "t" for e in entries)

    def test_parse_api_list_of_strings(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        entries = f._parse_api('["1.1.1.1:80","2.2.2.2:80"]', "http", "a")
        assert len(entries) == 2

    def test_parse_api_list_of_objects(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        body = json.dumps([{"ip": "1.1.1.1", "port": 80, "type": "https"},
                           {"Ip": "2.2.2.2", "Port": "8080"}])
        entries = f._parse_api(body, "http", "a")
        assert [e.address for e in entries] == ["https://1.1.1.1:80", "http://2.2.2.2:8080"]

    def test_parse_api_wrapper_dict(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        body = json.dumps({"data": [{"ip": "1.1.1.1", "port": 80}]})
        entries = f._parse_api(body, "http", "a")
        assert len(entries) == 1

    def test_parse_api_falls_back_to_text(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        entries = f._parse_api("1.1.1.1:80\nnotjson", "http", "a")
        assert len(entries) == 1

    def test_parse_html_adjacent_td(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        html = ("<table><tr><td>1.1.1.1</td><td>8080</td></tr>"
                "<tr><td>2.2.2.2</td><td>3128</td></tr></table>")
        entries = f._parse_html(html, "http", "h")
        assert {e.address for e in entries} == {"http://1.1.1.1:8080",
                                                 "http://2.2.2.2:3128"}

    def test_parse_html_bare_ipport(self, tmp_path):
        f = ProxyFetcher(self._mgr(tmp_path, []))
        entries = f._parse_html("contact us at 9.9.9.9:53 thanks", "http", "h")
        assert len(entries) == 1 and entries[0].host == "9.9.9.9"

    def test_fetch_source_updates_metadata(self, tmp_path):
        src = ProxySource("t", "https://t", "text", "http")
        mgr = self._mgr(tmp_path, [src])
        f = ProxyFetcher(mgr)
        with mock.patch.object(f, "_http_get", return_value="1.1.1.1:80\n2.2.2.2:81"):
            entries = f.fetch_source(src)
        assert len(entries) == 2
        assert src.proxy_count == 2
        assert src.last_error == ""

    def test_fetch_source_handles_failure(self, tmp_path):
        src = ProxySource("t", "https://t", "text", "http")
        mgr = self._mgr(tmp_path, [src])
        f = ProxyFetcher(mgr)
        with mock.patch.object(f, "_http_get", return_value=None):
            entries = f.fetch_source(src)
        assert entries == []
        assert src.last_error != ""


# ---------------------------------------------------------------------------
# ProxyValidator
# ---------------------------------------------------------------------------

class TestValidator:
    def test_validate_one_success_sets_latency(self):
        v = ProxyValidator(timeout=2)
        e = ProxyEntry.parse("1.1.1.1:80")
        with mock.patch("darkbrute.proxy_pool.requests.get") as g:
            g.return_value = types.SimpleNamespace(status_code=200)
            assert v.validate_one(e) is True
        assert e.alive is True
        assert e.latency >= 0.0

    def test_validate_one_all_fail(self):
        v = ProxyValidator(timeout=1, test_urls=("http://x",))
        e = ProxyEntry.parse("1.1.1.1:80")
        with mock.patch("darkbrute.proxy_pool.requests.get", side_effect=Exception("boom")):
            assert v.validate_one(e) is False
        assert e.alive is False

    def test_validate_all_returns_alive_sorted(self):
        v = ProxyValidator(timeout=1, test_urls=("http://x",))
        es = [ProxyEntry.parse(f"1.1.1.{i}:80") for i in range(1, 4)]

        def fake_validate(entry):
            entry.alive = entry.host.endswith("2") or entry.host.endswith("3")
            entry.latency = 0.5 if entry.host.endswith("2") else 0.1
            return entry.alive

        with mock.patch.object(v, "validate_one", side_effect=fake_validate):
            alive = v.validate_all(es)
        assert [e.host for e in alive] == ["1.1.1.3", "1.1.1.2"]  # sorted by latency

    def test_socks_skipped_without_pysocks(self, monkeypatch):
        monkeypatch.setattr("darkbrute.proxy_pool.HAS_SOCKS", False)
        v = ProxyValidator(timeout=1)
        e = ProxyEntry.parse("socks5://1.1.1.1:1080")
        with mock.patch("darkbrute.proxy_pool.requests.get") as g:
            assert v.validate_one(e) is False
            g.assert_not_called()


# ---------------------------------------------------------------------------
# ProxyPool (unified: external + file)
# ---------------------------------------------------------------------------

class TestProxyPool:
    def _make(self, tmp_path, file_proxies=None, ext_entries=None):
        p = tmp_path / "pool.json"
        sp = tmp_path / "sources.json"
        sp.write_text(json.dumps({"sources": []}))
        mgr = ProxySourceManager(str(sp))
        f = ProxyFetcher(mgr)
        v = ProxyValidator(timeout=1)
        # Fake file manager (duck-typed: get_proxies()).
        fm = types.SimpleNamespace(get_proxies=lambda: list(file_proxies or []))
        pool = ProxyPool(mgr, f, v, file_manager=fm, pool_path=str(p))
        # Inject fetch_all.
        pool.fetcher.fetch_all = lambda: (list(ext_entries or []), [])
        return pool, v

    def test_refresh_merges_file_and_external_and_dedups(self, tmp_path):
        ext = [ProxyEntry.parse("1.1.1.1:80", "http", "net"),
               ProxyEntry.parse("2.2.2.2:80", "http", "net")]
        file_ = ["1.1.1.1:80", "3.3.3.3:3128"]  # one dup, one new
        pool, v = self._make(tmp_path, file_proxies=file_, ext_entries=ext)
        # All alive.
        v.validate_all = lambda entries, **k: list(entries)
        stats = pool.refresh(max_proxies=100, include_file=True)
        assert stats["from_file"] == 2
        assert stats["unique"] == 3   # 1.1.1.1 deduped
        assert stats["alive"] == 3
        addrs = {e.address for e in pool.get_entries()}
        assert addrs == {"http://1.1.1.1:80", "http://2.2.2.2:80", "http://3.3.3.3:3128"}

    def test_refresh_respects_max_proxies_cap(self, tmp_path):
        ext = [ProxyEntry.parse(f"1.1.1.{i}:80", "http", "net") for i in range(1, 21)]
        pool, v = self._make(tmp_path, ext_entries=ext)
        v.validate_all = lambda entries, **k: list(entries)
        stats = pool.refresh(max_proxies=5)
        assert stats["validated"] == 5
        assert stats["alive"] == 5
        assert len(pool.get_entries()) == 5

    def test_refresh_excludes_file_when_disabled(self, tmp_path):
        ext = [ProxyEntry.parse("1.1.1.1:80", "http", "net")]
        pool, v = self._make(tmp_path, file_proxies=["9.9.9.9:53"], ext_entries=ext)
        v.validate_all = lambda entries, **k: list(entries)
        stats = pool.refresh(max_proxies=100, include_file=False)
        assert stats["from_file"] == 0
        assert stats["alive"] == 1
        assert all(e.host != "9.9.9.9" for e in pool.get_entries())

    def test_refresh_keeps_only_alive(self, tmp_path):
        ext = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        pool, v = self._make(tmp_path, ext_entries=ext)
        v.validate_all = lambda entries, **k: [e for e in entries if e.host == "2.2.2.2"]
        pool.refresh(max_proxies=100)
        assert len(pool.get_entries()) == 1
        assert pool.get_entries()[0].host == "2.2.2.2"

    def test_persisted_across_instances(self, tmp_path):
        ext = [ProxyEntry.parse("1.1.1.1:80")]
        pool, v = self._make(tmp_path, ext_entries=ext)
        v.validate_all = lambda entries, **k: list(entries)
        pool.refresh(max_proxies=100)
        # New pool loads from the same JSON.
        sp = tmp_path / "sources.json"
        mgr = ProxySourceManager(str(sp))
        pool2 = ProxyPool(mgr, ProxyFetcher(mgr), ProxyValidator(),
                          file_manager=None, pool_path=str(tmp_path / "pool.json"))
        assert len(pool2.get_entries()) == 1

    def test_get_proxy_strategies(self, tmp_path):
        ext = [ProxyEntry.parse(f"1.1.1.{i}:80") for i in range(1, 4)]
        pool, v = self._make(tmp_path, ext_entries=ext)
        v.validate_all = lambda entries, **k: list(entries)
        pool.refresh(max_proxies=100)
        # Round-robin cycles.
        a = pool.get_proxy("round-robin")
        b = pool.get_proxy("round-robin")
        assert a.address != b.address
        # Fastest = min latency (distinct values so it's deterministic).
        for e in pool.get_entries():
            e.latency = 0.9 if e.host == "1.1.1.2" else (0.1 if e.host == "1.1.1.1" else 0.5)
        assert pool.get_proxy("fastest").host == "1.1.1.1"
        # Random returns a member.
        assert pool.get_proxy("random") in pool.get_entries()

    def test_clear_and_remove(self, tmp_path):
        ext = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        pool, v = self._make(tmp_path, ext_entries=ext)
        v.validate_all = lambda entries, **k: list(entries)
        pool.refresh(max_proxies=100)
        assert pool.remove_proxy("http://1.1.1.1:80") is True
        assert len(pool.get_entries()) == 1
        pool.clear_pool()
        assert pool.get_entries() == []


# ---------------------------------------------------------------------------
# ProxyRouter (failover)
# ---------------------------------------------------------------------------

class TestRouter:
    def _pool(self, entries):
        pool = mock.Mock(spec=ProxyPool)
        pool.get_entries.return_value = entries
        picks = iter(entries)

        def get_proxy(_strategy=None):
            try:
                return next(picks)
            except StopIteration:
                return None
        pool.get_proxy.side_effect = get_proxy
        return pool

    def test_route_uses_first_working_proxy(self):
        entries = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        router = ProxyRouter(self._pool(entries))
        with mock.patch("darkbrute.proxy_pool.requests.request") as r:
            r.return_value = types.SimpleNamespace(status_code=200, text="ok", content=b"ok")
            resp = router.get("http://target")
        assert resp.status_code == 200
        # Only the first proxy should have been tried.
        assert r.call_count == 1
        assert r.call_args.kwargs["proxies"]["http"] == "http://1.1.1.1:80"

    def test_route_failover_to_next_proxy(self):
        entries = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        router = ProxyRouter(self._pool(entries))
        ok = types.SimpleNamespace(status_code=200, text="ok", content=b"ok")
        with mock.patch("darkbrute.proxy_pool.requests.request",
                        side_effect=[ConnectionError("dead"), ok]) as r:
            resp = router.get("http://target", retries=5)
        assert resp.status_code == 200
        assert r.call_count == 2

    def test_route_raises_when_all_fail(self):
        entries = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        router = ProxyRouter(self._pool(entries), max_retries=5)
        with mock.patch("darkbrute.proxy_pool.requests.request",
                        side_effect=ConnectionError("dead")):
            with pytest.raises(ProxyRouteError):
                router.get("http://target")

    def test_route_empty_pool_raises(self):
        pool = mock.Mock(spec=ProxyPool)
        pool.get_entries.return_value = []
        router = ProxyRouter(pool)
        with pytest.raises(ProxyRouteError):
            router.get("http://target")

    def test_route_retries_5xx(self):
        entries = [ProxyEntry.parse("1.1.1.1:80"), ProxyEntry.parse("2.2.2.2:80")]
        router = ProxyRouter(self._pool(entries))
        bad = types.SimpleNamespace(status_code=503, text="", content=b"")
        ok = types.SimpleNamespace(status_code=200, text="ok", content=b"ok")
        with mock.patch("darkbrute.proxy_pool.requests.request",
                        side_effect=[bad, ok]) as r:
            resp = router.get("http://target", retries=5)
        assert resp.status_code == 200
        assert r.call_count == 2


# ---------------------------------------------------------------------------
# ProxyFileManager / ProxyFilePool
# ---------------------------------------------------------------------------

class TestProxyFile:
    def test_add_remove_clear(self, tmp_path):
        p = tmp_path / "proxies.txt"
        fm = ProxyFileManager(str(p))
        assert fm.add_proxy("1.1.1.1:80") is True
        assert fm.add_proxy("1.1.1.1:80") is False   # dup
        assert fm.add_proxy("not-a-proxy") is False   # invalid
        assert fm.get_proxy_count() == 1
        assert fm.remove_proxy("1.1.1.1:80") is True
        assert fm.get_proxy_count() == 0
        fm.add_proxy("2.2.2.2:8080")
        fm.clear_proxies()
        assert fm.get_proxy_count() == 0
        # File should persist.
        assert "2.2.2.2" not in p.read_text()

    def test_file_pool_validate(self, tmp_path):
        p = tmp_path / "proxies.txt"
        fm = ProxyFileManager(str(p))
        fm.add_proxy("1.1.1.1:80")
        fm.add_proxy("2.2.2.2:80")
        fp = ProxyFilePool(fm, str(tmp_path / "fp.json"))
        v = ProxyValidator(timeout=1)

        def fake_validate(entries, **k):
            for e in entries:
                e.alive = e.host == "2.2.2.2"
                e.latency = 0.2
            return [e for e in entries if e.alive]
        v.validate_all = fake_validate
        alive = fp.validate(v)
        assert alive == 1
        status = {e.host: e.alive for e in fp.get_entries()}
        assert status == {"1.1.1.1": False, "2.2.2.2": True}

    def test_file_pool_persisted(self, tmp_path):
        p = tmp_path / "proxies.txt"
        fm = ProxyFileManager(str(p))
        fm.add_proxy("1.1.1.1:80")
        fp = ProxyFilePool(fm, str(tmp_path / "fp.json"))
        fp.refresh_from_file()
        # New manager loads the same pool file.
        fp2 = ProxyFilePool(fm, str(tmp_path / "fp.json"))
        assert fp2.get_proxy_count() == 1


# ---------------------------------------------------------------------------
# GUI smoke (in-process, no real network)
# ---------------------------------------------------------------------------

class TestGUI:
    def test_status_and_metrics(self, tmp_path, monkeypatch):
        from darkbrute.gui import CSPProxyGUI
        g = CSPProxyGUI(
            host="127.0.0.1", port=0, html_dir="gui",
            sources_path=str(tmp_path / "s.json"),
            proxies_file=str(tmp_path / "p.txt"),
            pool_path=str(tmp_path / "pool.json"),
        )
        status = g.get_status()
        assert "pool" in status and "sources" in status
        assert "file" in status and "file_pool" in status
        m = g.get_metrics()
        assert "socks_support" in m

    def test_add_remove_source_via_gui(self, tmp_path):
        from darkbrute.gui import CSPProxyGUI
        g = CSPProxyGUI(
            host="127.0.0.1", port=0, html_dir="gui",
            sources_path=str(tmp_path / "s.json"),
            proxies_file=str(tmp_path / "p.txt"),
            pool_path=str(tmp_path / "pool.json"),
        )
        assert g.add_source("Z", "https://z/p.txt", "text", "socks5", "d")
        assert any(s["name"] == "Z" for s in g.source_manager.get_sources())
        assert g.remove_source("Z")
