"""HTTP fetching (with SSRF-safe redirects), backoff scheduling, and watch evaluation."""

from __future__ import annotations

import asyncio
import html
import logging
import time
from dataclasses import dataclass
from typing import Awaitable, Callable
from urllib.parse import urljoin

from bot.config import Settings
from bot.db import Database, Watch
from bot.extractors import (
    ExtractionError,
    SSRFError,
    compute_content_hash,
    evaluate_threshold,
    extract_numeric_value,
    match_keyword,
    parse_feed_entries,
    validate_url_ssrf,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class FetchResult:
    status: int
    body: str
    content_type: str = ""
    final_url: str = ""


@dataclass(frozen=True, slots=True)
class WatchCheckOutcome:
    watch_id: int
    triggered: bool
    alert_text: str | None
    summary: str
    error: str | None = None


Fetcher = Callable[[str], Awaitable[FetchResult]]


def compute_backoff(base_interval: int, consecutive_errors: int, max_backoff: int = 3600) -> int:
    """Compute exponential backoff delay in seconds capped at max_backoff."""
    exponent = max(0, min(consecutive_errors - 1, 8))
    delay = base_interval * (2 ** exponent)
    return min(max_backoff, max(base_interval, delay))


async def default_aiohttp_fetch(url: str, settings: Settings, max_redirects: int = 5) -> FetchResult:
    """Fetch a URL using aiohttp while validating every redirect hop against SSRF."""
    import aiohttp

    current_url = url
    timeout = aiohttp.ClientTimeout(total=settings.http_timeout_sec)
    headers = {"User-Agent": settings.user_agent, "Accept": "*/*"}

    async with aiohttp.ClientSession(timeout=timeout, headers=headers) as session:
        for _ in range(max_redirects + 1):
            validate_url_ssrf(current_url, allow_private=settings.allow_private_networks)
            async with session.get(current_url, allow_redirects=False) as resp:
                if resp.status in {301, 302, 303, 307, 308}:
                    location = resp.headers.get("Location")
                    if not location:
                        raise RuntimeError(f"HTTP {resp.status} redirect without Location header")
                    current_url = urljoin(current_url, location)
                    continue
                if resp.status >= 400:
                    raise RuntimeError(f"HTTP {resp.status} from {current_url}")
                raw = await resp.content.read(settings.max_response_bytes + 1)
                if len(raw) > settings.max_response_bytes:
                    raw = raw[: settings.max_response_bytes]
                charset = resp.charset or "utf-8"
                body = raw.decode(charset, errors="replace")
                return FetchResult(
                    status=resp.status,
                    body=body,
                    content_type=resp.headers.get("Content-Type", ""),
                    final_url=str(resp.url),
                )
    raise RuntimeError(f"Too many redirects (> {max_redirects})")


class WatchChecker:
    """Evaluates watches against fetched content and persists state transitions."""

    def __init__(
        self,
        db: Database,
        settings: Settings,
        fetcher: Fetcher | None = None,
    ) -> None:
        self.db = db
        self.settings = settings
        self._fetcher = fetcher

    async def _fetch(self, url: str) -> FetchResult:
        if self._fetcher is not None:
            return await self._fetcher(url)
        return await default_aiohttp_fetch(url, self.settings)

    def _cooldown_ready(self, watch: Watch, now: float) -> bool:
        if watch.last_alert_at is None or watch.cooldown_sec <= 0:
            return True
        return (now - watch.last_alert_at) >= watch.cooldown_sec

    async def check_watch(
        self,
        watch: Watch,
        now: float | None = None,
        manual: bool = False,
    ) -> WatchCheckOutcome:
        ts = time.time() if now is None else now
        try:
            result = await self._fetch(watch.url)
            content_hash = compute_content_hash(result.body)

            if watch.mode in {"keyword_appear", "keyword_disappear"}:
                return self._eval_keyword(watch, result.body, content_hash, ts, manual)
            if watch.mode == "value":
                return self._eval_value(watch, result.body, content_hash, ts, manual)
            if watch.mode == "rss":
                return self._eval_rss(watch, result.body, content_hash, ts)
            raise ExtractionError(f"Unsupported watch mode: {watch.mode}")

        except (SSRFError, ExtractionError, RuntimeError, OSError, asyncio.TimeoutError) as exc:
            err_count = watch.consecutive_errors + 1
            delay = compute_backoff(watch.interval_sec, err_count, self.settings.max_backoff_sec)
            self.db.record_check_error(
                watch_id=watch.id,
                checked_at=ts,
                next_check_at=ts + delay,
                consecutive_errors=err_count,
                error_message=str(exc),
            )
            logger.warning("Watch #%d check failed (%d consecutive): %s", watch.id, err_count, exc)
            return WatchCheckOutcome(
                watch_id=watch.id,
                triggered=False,
                alert_text=None,
                summary=f"Error ({err_count}x, retry in {delay}s): {exc}",
                error=str(exc),
            )

    def _eval_keyword(
        self,
        watch: Watch,
        body: str,
        content_hash: str,
        ts: float,
        manual: bool,
    ) -> WatchCheckOutcome:
        matched = match_keyword(body, watch.pattern)
        prev_matched = None if watch.last_match_state is None else bool(watch.last_match_state)
        hash_changed = watch.last_content_hash != content_hash
        cooldown_ok = manual or self._cooldown_ready(watch, ts)

        triggered = False
        if watch.mode == "keyword_appear":
            if matched and cooldown_ok and (prev_matched is not True or hash_changed):
                triggered = True
        else:  # keyword_disappear
            if not matched and cooldown_ok and prev_matched is True:
                triggered = True

        self.db.record_check_success(
            watch_id=watch.id,
            checked_at=ts,
            next_check_at=ts + watch.interval_sec,
            content_hash=content_hash,
            last_value="matched" if matched else "not_matched",
            last_match_state=1 if matched else 0,
            alerted=triggered,
        )

        safe_name = html.escape(watch.name)
        safe_pattern = html.escape(watch.pattern)
        safe_url = html.escape(watch.url)
        if triggered:
            verb = "appeared" if watch.mode == "keyword_appear" else "disappeared"
            alert = (
                f"🔔 <b>Alert #{watch.id}: {safe_name}</b>\n"
                f"Keyword <code>{safe_pattern}</code> {verb}.\n"
                f"🔗 {safe_url}"
            )
            return WatchCheckOutcome(watch.id, True, alert, f"Triggered: keyword {verb}")

        state_label = "present" if matched else "absent"
        return WatchCheckOutcome(watch.id, False, None, f"OK: keyword is {state_label}")

    def _eval_value(
        self,
        watch: Watch,
        body: str,
        content_hash: str,
        ts: float,
        manual: bool,
    ) -> WatchCheckOutcome:
        current = extract_numeric_value(body, watch.pattern)
        previous = float(watch.last_value) if watch.last_value is not None else None
        condition_met = evaluate_threshold(current, watch.operator, watch.threshold, previous)
        prev_met = bool(watch.last_match_state) if watch.last_match_state is not None else False
        cooldown_ok = manual or self._cooldown_ready(watch, ts)

        value_changed = previous is None or current != previous
        triggered = False
        if condition_met and cooldown_ok:
            if watch.operator == "changed":
                triggered = True
            elif not prev_met or value_changed:
                triggered = True

        self.db.record_check_success(
            watch_id=watch.id,
            checked_at=ts,
            next_check_at=ts + watch.interval_sec,
            content_hash=content_hash,
            last_value=f"{current:g}",
            last_match_state=1 if condition_met else 0,
            alerted=triggered,
        )

        safe_name = html.escape(watch.name)
        safe_url = html.escape(watch.url)
        if triggered:
            rule = (
                f"changed ({previous:g} → {current:g})"
                if watch.operator == "changed" and previous is not None
                else f"{current:g} {watch.operator} {watch.threshold:g}"
            )
            alert = (
                f"📊 <b>Alert #{watch.id}: {safe_name}</b>\n"
                f"Value matched rule: <code>{html.escape(rule)}</code>\n"
                f"🔗 {safe_url}"
            )
            return WatchCheckOutcome(watch.id, True, alert, f"Triggered: value={current:g}")

        return WatchCheckOutcome(watch.id, False, None, f"OK: value={current:g}")

    def _eval_rss(
        self,
        watch: Watch,
        body: str,
        content_hash: str,
        ts: float,
    ) -> WatchCheckOutcome:
        entries = parse_feed_entries(body)
        all_keys = [e.key for e in entries]
        is_first_seed = not self.db.has_any_seen_entries(watch.id)

        if is_first_seed:
            self.db.mark_entries_seen(watch.id, all_keys, seen_at=ts)
            self.db.record_check_success(
                watch_id=watch.id,
                checked_at=ts,
                next_check_at=ts + watch.interval_sec,
                content_hash=content_hash,
                last_value=str(len(entries)),
                last_match_state=0,
                alerted=False,
            )
            return WatchCheckOutcome(watch.id, False, None, f"Seeded {len(entries)} existing feed items")

        unseen_keys = set(self.db.filter_unseen_entries(watch.id, all_keys))
        new_entries = [e for e in entries if e.key in unseen_keys]
        self.db.mark_entries_seen(watch.id, unseen_keys, seen_at=ts)

        triggered = bool(new_entries)
        self.db.record_check_success(
            watch_id=watch.id,
            checked_at=ts,
            next_check_at=ts + watch.interval_sec,
            content_hash=content_hash,
            last_value=str(len(entries)),
            last_match_state=1 if triggered else 0,
            alerted=triggered,
        )

        if not triggered:
            return WatchCheckOutcome(watch.id, False, None, f"OK: 0 new items ({len(entries)} total)")

        safe_name = html.escape(watch.name)
        lines = [f"📰 <b>New feed items — #{watch.id} {safe_name}</b>"]
        for entry in new_entries[:5]:
            title = html.escape(entry.title[:160])
            if entry.link:
                lines.append(f'• <a href="{html.escape(entry.link)}">{title}</a>')
            else:
                lines.append(f"• {title}")
        if len(new_entries) > 5:
            lines.append(f"…and {len(new_entries) - 5} more item(s).")

        return WatchCheckOutcome(
            watch.id,
            True,
            "\n".join(lines),
            f"Triggered: {len(new_entries)} new feed item(s)",
        )


async def run_poll_loop(
    bot: object,
    db: Database,
    checker: WatchChecker,
    settings: Settings,
    stop_event: asyncio.Event,
) -> None:
    """Continuously poll due watches and dispatch Telegram alerts."""
    sem = asyncio.Semaphore(settings.max_concurrency)

    async def _handle_watch(watch: Watch) -> None:
        async with sem:
            outcome = await checker.check_watch(watch)
            if outcome.triggered and outcome.alert_text:
                target_chat = db.get_target_chat(watch.owner_id) or watch.owner_id
                try:
                    await bot.send_message(  # type: ignore[attr-defined]
                        chat_id=target_chat,
                        text=outcome.alert_text,
                        parse_mode="HTML",
                        disable_web_page_preview=True,
                    )
                except Exception as exc:
                    logger.error("Failed to send alert for watch #%d to %s: %s", watch.id, target_chat, exc)

    while not stop_event.is_set():
        try:
            due = db.due_watches(limit=50)
            if due:
                await asyncio.gather(*(_handle_watch(w) for w in due))
        except Exception as exc:
            logger.exception("Unexpected error in poll loop: %s", exc)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=settings.poll_tick_sec)
        except asyncio.TimeoutError:
            continue
