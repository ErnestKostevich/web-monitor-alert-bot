"""Unit tests for Web, JSON API & RSS/Atom Monitor Alert Bot (stdlib-only)."""

from __future__ import annotations

import asyncio
import logging
import socket
import unittest

from bot.checker import FetchResult, WatchChecker, compute_backoff
from bot.config import Settings
from bot.db import Database
from bot.extractors import (
    ExtractionError,
    SSRFError,
    evaluate_threshold,
    extract_numeric_value,
    match_keyword,
    parse_feed_entries,
    validate_url_ssrf,
)
from bot.handlers import parse_add_oneliner
from bot.logging_setup import TokenRedactingFilter


def _fake_public_resolver(host: str, port: int, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def _fake_private_resolver(host: str, port: int, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.15", port))]


class TestExtractorsAndSSRF(unittest.TestCase):
    def test_ssrf_blocks_localhost_and_private_ips(self) -> None:
        for bad in (
            "http://localhost/admin",
            "http://127.0.0.1:8080/health",
            "http://169.254.169.254/latest/meta-data/",
            "http://192.168.1.1/",
            "http://[::1]/",
            "file:///etc/passwd",
            "ftp://example.com/file",
        ):
            with self.assertRaises(SSRFError, msg=f"Should block {bad}"):
                validate_url_ssrf(bad)

    def test_ssrf_blocks_domain_resolving_to_private_ip(self) -> None:
        with self.assertRaises(SSRFError):
            validate_url_ssrf("https://internal.example.com", resolver=_fake_private_resolver)

    def test_ssrf_allows_public_ip_and_allow_private_override(self) -> None:
        self.assertEqual(
            validate_url_ssrf("https://example.com/price", resolver=_fake_public_resolver),
            "https://example.com/price",
        )
        self.assertEqual(
            validate_url_ssrf("http://127.0.0.1:8000/test", allow_private=True),
            "http://127.0.0.1:8000/test",
        )

    def test_keyword_substring_and_regex(self) -> None:
        body = "<div>Status: IN STOCK — 3 units left</div>"
        self.assertTrue(match_keyword(body, "in stock"))
        self.assertFalse(match_keyword(body, "sold out"))
        self.assertTrue(match_keyword(body, r"re:\d+\s+units\s+left"))
        self.assertFalse(match_keyword(body, r"re:out\s+of\s+stock"))

    def test_numeric_extraction_json_and_regex(self) -> None:
        payload = '{"data": {"items": [{"price": "$1,249.50"}, {"price": 89}]}}'
        self.assertAlmostEqual(extract_numeric_value(payload, "json:data.items.0.price"), 1249.50)
        self.assertAlmostEqual(extract_numeric_value(payload, "json:data.items.1.price"), 89.0)
        html_body = '<span class="price">EUR 1 299,90</span>'
        self.assertAlmostEqual(extract_numeric_value(html_body, r"EUR\s*([\d\s,]+)"), 1299.90)

        with self.assertRaises(ExtractionError):
            extract_numeric_value(payload, "json:data.missing")

    def test_evaluate_threshold(self) -> None:
        self.assertTrue(evaluate_threshold(95.0, "<", 100.0))
        self.assertFalse(evaluate_threshold(105.0, "<", 100.0))
        self.assertTrue(evaluate_threshold(100.0, "<=", 100.0))
        self.assertTrue(evaluate_threshold(101.0, ">", 100.0))
        self.assertTrue(evaluate_threshold(100.0, ">=", 100.0))
        self.assertFalse(evaluate_threshold(10.0, "changed", None, previous=None))
        self.assertFalse(evaluate_threshold(10.0, "changed", None, previous=10.0))
        self.assertTrue(evaluate_threshold(12.0, "changed", None, previous=10.0))

    def test_parse_rss_and_atom(self) -> None:
        rss_xml = """<?xml version="1.0"?>
        <rss version="2.0"><channel><title>Feed</title>
          <item><guid>id-1</guid><title>Post 1</title><link>https://example.com/1</link></item>
          <item><guid>id-2</guid><title>Post 2</title><link>https://example.com/2</link></item>
        </channel></rss>"""
        rss_entries = parse_feed_entries(rss_xml)
        self.assertEqual(len(rss_entries), 2)
        self.assertEqual(rss_entries[0].key, "id-1")
        self.assertEqual(rss_entries[1].link, "https://example.com/2")

        atom_xml = """<?xml version="1.0"?>
        <feed xmlns="http://www.w3.org/2005/Atom">
          <entry><id>tag:1</id><title>Atom Entry</title><link rel="alternate" href="https://example.com/a1"/></entry>
        </feed>"""
        atom_entries = parse_feed_entries(atom_xml)
        self.assertEqual(len(atom_entries), 1)
        self.assertEqual(atom_entries[0].key, "tag:1")
        self.assertEqual(atom_entries[0].link, "https://example.com/a1")


class TestCheckerAndDatabase(unittest.TestCase):
    def setUp(self) -> None:
        self.db = Database(":memory:")
        self.settings = Settings(bot_token="123456:TEST_TOKEN_SECRET_VALUE_123456", db_path=":memory:")

    def tearDown(self) -> None:
        self.db.close()

    def test_keyword_appear_disappear_and_cooldown(self) -> None:
        pages = ["Sold out", "In stock now!", "In stock now! (updated)", "Sold out again"]
        idx = {"i": 0}

        async def fake_fetch(url: str) -> FetchResult:
            body = pages[idx["i"]]
            idx["i"] += 1
            return FetchResult(status=200, body=body, final_url=url)

        checker = WatchChecker(self.db, self.settings, fetcher=fake_fetch)
        watch = self.db.create_watch(
            owner_id=42,
            name="GPU",
            url="https://example.com/gpu",
            mode="keyword_appear",
            pattern="in stock",
            interval_sec=60,
            cooldown_sec=300,
            now=1000.0,
        )

        # 1st check: absent -> no alert
        o1 = asyncio.run(checker.check_watch(watch, now=1000.0))
        self.assertFalse(o1.triggered)

        # 2nd check: appears -> alert
        w2 = self.db.get_watch(watch.id)
        assert w2 is not None
        o2 = asyncio.run(checker.check_watch(w2, now=1060.0))
        self.assertTrue(o2.triggered)

        # 3rd check: still present with changed hash, but within cooldown -> suppressed
        w3 = self.db.get_watch(watch.id)
        assert w3 is not None
        o3 = asyncio.run(checker.check_watch(w3, now=1120.0))
        self.assertFalse(o3.triggered)

    def test_value_threshold_and_backoff(self) -> None:
        responses = ['{"price": 120}', '{"price": 85}', RuntimeError("HTTP 503")]
        pos = {"i": 0}

        async def fake_fetch(url: str) -> FetchResult:
            item = responses[pos["i"]]
            pos["i"] += 1
            if isinstance(item, Exception):
                raise item
            return FetchResult(status=200, body=item, final_url=url)

        checker = WatchChecker(self.db, self.settings, fetcher=fake_fetch)
        watch = self.db.create_watch(
            owner_id=42,
            name="Price",
            url="https://api.example.com/p",
            mode="value",
            pattern="json:price",
            operator="<",
            threshold=100.0,
            interval_sec=60,
            cooldown_sec=0,
            now=2000.0,
        )

        o1 = asyncio.run(checker.check_watch(watch, now=2000.0))
        self.assertFalse(o1.triggered)

        w2 = self.db.get_watch(watch.id)
        assert w2 is not None
        o2 = asyncio.run(checker.check_watch(w2, now=2060.0))
        self.assertTrue(o2.triggered)
        self.assertIn("85 &lt; 100", o2.alert_text or "")

        # Error triggers backoff
        w3 = self.db.get_watch(watch.id)
        assert w3 is not None
        o3 = asyncio.run(checker.check_watch(w3, now=2120.0))
        self.assertIsNotNone(o3.error)
        w4 = self.db.get_watch(watch.id)
        assert w4 is not None
        self.assertEqual(w4.consecutive_errors, 1)
        self.assertEqual(compute_backoff(60, 3, max_backoff=3600), 240)

    def test_rss_seed_then_alert_new_entry(self) -> None:
        feed_v1 = """<rss version="2.0"><channel>
          <item><guid>a</guid><title>Old</title><link>https://example.com/a</link></item>
        </channel></rss>"""
        feed_v2 = """<rss version="2.0"><channel>
          <item><guid>b</guid><title>Brand New</title><link>https://example.com/b</link></item>
          <item><guid>a</guid><title>Old</title><link>https://example.com/a</link></item>
        </channel></rss>"""
        feeds = [feed_v1, feed_v2, feed_v2]
        pos = {"i": 0}

        async def fake_fetch(url: str) -> FetchResult:
            body = feeds[pos["i"]]
            pos["i"] += 1
            return FetchResult(status=200, body=body, final_url=url)

        checker = WatchChecker(self.db, self.settings, fetcher=fake_fetch)
        watch = self.db.create_watch(
            owner_id=7,
            name="Blog",
            url="https://example.com/rss",
            mode="rss",
            interval_sec=300,
            now=3000.0,
        )

        # First run seeds without alerting
        o1 = asyncio.run(checker.check_watch(watch, now=3000.0))
        self.assertFalse(o1.triggered)
        self.assertIn("Seeded 1", o1.summary)

        # Second run alerts on 'b' only
        w2 = self.db.get_watch(watch.id)
        assert w2 is not None
        o2 = asyncio.run(checker.check_watch(w2, now=3300.0))
        self.assertTrue(o2.triggered)
        self.assertIn("Brand New", o2.alert_text or "")

        # Third run with same feed does not re-alert
        w3 = self.db.get_watch(watch.id)
        assert w3 is not None
        o3 = asyncio.run(checker.check_watch(w3, now=3600.0))
        self.assertFalse(o3.triggered)

    def test_token_redacting_filter_and_oneliner_parser(self) -> None:
        flt = TokenRedactingFilter(secrets=["super-secret-key"])
        rec = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Calling https://api.telegram.org/bot123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZ123/getMe with %s",
            args=("super-secret-key",),
            exc_info=None,
        )
        flt.filter(rec)
        formatted = rec.getMessage()
        self.assertNotIn("ABCDEFGHIJKLMNOPQRSTUVWXYZ123", formatted)
        self.assertNotIn("super-secret-key", formatted)
        self.assertIn("[REDACTED_TOKEN]", formatted)
        self.assertIn("[REDACTED]", formatted)

        parsed = parse_add_oneliner(
            'value https://api.example.com/p json:price <= 49.99 120 "Cheap Deal"',
            default_interval=300,
            min_interval=30,
        )
        self.assertEqual(parsed["mode"], "value")
        self.assertEqual(parsed["operator"], "<=")
        self.assertAlmostEqual(parsed["threshold"], 49.99)
        self.assertEqual(parsed["interval_sec"], 120)
        self.assertEqual(parsed["name"], "Cheap Deal")


if __name__ == "__main__":
    unittest.main()
