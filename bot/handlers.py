"""Telegram command handlers (aiogram v3) with interactive FSM and one-liner /add."""

from __future__ import annotations

import html
import shlex
from typing import Any
from urllib.parse import urlparse

from bot.checker import WatchChecker
from bot.config import Settings
from bot.db import VALID_MODES, VALID_OPERATORS, Database
from bot.extractors import SSRFError, validate_url_ssrf


def parse_add_oneliner(raw_args: str, default_interval: int, min_interval: int) -> dict[str, Any]:
    """Parse one-liner /add arguments into a watch spec dictionary.

    Supported formats:
      rss <url> [interval_sec] [name]
      keyword_appear <url> <pattern> [interval_sec] [name]
      keyword_disappear <url> <pattern> [interval_sec] [name]
      value <url> <pattern> changed [interval_sec] [name]
      value <url> <pattern> <op> <threshold> [interval_sec] [name]
    """
    tokens = shlex.split(raw_args)
    if len(tokens) < 2:
        raise ValueError("Not enough arguments. Run /add without args for interactive setup.")

    mode = tokens[0].lower()
    if mode not in VALID_MODES:
        raise ValueError(f"Invalid mode {mode!r}. Use: keyword_appear, keyword_disappear, value, rss.")

    url = tokens[1]
    pattern = ""
    operator = ""
    threshold: float | None = None
    idx = 2

    if mode in {"keyword_appear", "keyword_disappear"}:
        if len(tokens) < 3:
            raise ValueError(f"Mode {mode} requires a keyword or re:<regex> pattern.")
        pattern = tokens[2]
        idx = 3
    elif mode == "value":
        if len(tokens) < 4:
            raise ValueError("Mode value requires: <url> <pattern> <op> [threshold] [interval_sec] [name]")
        pattern = tokens[2]
        operator = tokens[3].lower()
        if operator not in VALID_OPERATORS or not operator:
            raise ValueError("Operator must be one of: <, >, <=, >=, changed")
        idx = 4
        if operator != "changed":
            if len(tokens) < 5:
                raise ValueError(f"Operator {operator!r} requires a numeric threshold.")
            try:
                threshold = float(tokens[4])
            except ValueError as exc:
                raise ValueError(f"Invalid numeric threshold: {tokens[4]!r}") from exc
            idx = 5

    interval_sec = default_interval
    name_parts: list[str] = []
    if idx < len(tokens):
        if tokens[idx].isdigit():
            interval_sec = max(min_interval, int(tokens[idx]))
            name_parts = tokens[idx + 1 :]
        else:
            name_parts = tokens[idx:]

    host = urlparse(url).hostname or url[:40]
    name = " ".join(name_parts).strip() or f"{mode}:{host}"

    return {
        "mode": mode,
        "url": url,
        "pattern": pattern,
        "operator": operator,
        "threshold": threshold,
        "interval_sec": interval_sec,
        "name": name,
    }


def build_router(db: Database, checker: WatchChecker, settings: Settings):
    """Build and return an aiogram v3 Router bound to db, checker, and settings."""
    from aiogram import F, Router
    from aiogram.filters import Command, CommandObject
    from aiogram.fsm.context import FSMContext
    from aiogram.fsm.state import State, StatesGroup
    from aiogram.types import Message

    router = Router(name="web-monitor")

    class AddWatchForm(StatesGroup):
        mode = State()
        url = State()
        pattern = State()
        rule = State()
        interval = State()
        name = State()

    def _is_authorized(user_id: int | None) -> bool:
        if user_id is None:
            return False
        if not settings.admin_user_ids:
            return True
        return user_id in settings.admin_user_ids

    @router.message(Command("start", "help"))
    async def cmd_start(message: Message) -> None:
        if not _is_authorized(message.from_user.id if message.from_user else None):
            await message.answer("⛔ Access restricted.")
            return
        text = (
            "👋 <b>Web, JSON &amp; RSS Monitor Bot</b>\n\n"
            "<b>Commands:</b>\n"
            "• <code>/add</code> — interactive wizard or one-liner:\n"
            "  <code>/add rss https://example.com/feed.xml 600</code>\n"
            "  <code>/add keyword_appear https://example.com &quot;in stock&quot; 300</code>\n"
            "  <code>/add keyword_disappear https://example.com &quot;sold out&quot; 300</code>\n"
            "  <code>/add value https://api.example.com/p json:price &lt; 100 300</code>\n"
            "• <code>/list</code> — show your watches\n"
            "• <code>/pause &lt;id&gt;</code> / <code>/resume &lt;id&gt;</code> — pause or resume\n"
            "• <code>/remove &lt;id&gt;</code> — delete a watch\n"
            "• <code>/test &lt;id&gt;</code> — run an immediate check\n"
            "• <code>/setchannel &lt;chat_id|dm&gt;</code> — route alerts to a channel or DM\n"
            "• <code>/status</code> — bot &amp; watch health summary\n"
            "• <code>/cancel</code> — cancel interactive /add"
        )
        await message.answer(text, parse_mode="HTML")

    @router.message(Command("cancel"))
    async def cmd_cancel(message: Message, state: FSMContext) -> None:
        await state.clear()
        await message.answer("Cancelled.")

    @router.message(Command("add"))
    async def cmd_add(message: Message, command: CommandObject, state: FSMContext) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            await message.answer("⛔ Access restricted.")
            return

        if db.count_watches(user_id) >= settings.max_watches_per_user:
            await message.answer(f"Limit reached ({settings.max_watches_per_user} watches). Remove one first.")
            return

        raw_args = (command.args or "").strip()
        if not raw_args:
            await state.clear()
            await state.set_state(AddWatchForm.mode)
            await message.answer(
                "Choose watch mode (reply with one):\n"
                "<code>keyword_appear</code> | <code>keyword_disappear</code> | <code>value</code> | <code>rss</code>",
                parse_mode="HTML",
            )
            return

        try:
            spec = parse_add_oneliner(raw_args, settings.default_interval_sec, settings.min_interval_sec)
            validate_url_ssrf(spec["url"], allow_private=settings.allow_private_networks)
        except (ValueError, SSRFError) as exc:
            await message.answer(f"❌ {html.escape(str(exc))}", parse_mode="HTML")
            return

        watch = db.create_watch(
            owner_id=user_id,
            name=spec["name"],
            url=spec["url"],
            mode=spec["mode"],
            pattern=spec["pattern"],
            operator=spec["operator"],
            threshold=spec["threshold"],
            interval_sec=spec["interval_sec"],
            cooldown_sec=settings.default_cooldown_sec,
        )
        await message.answer(
            f"✅ Created watch <b>#{watch.id}</b> ({html.escape(watch.name)})\n"
            f"Mode: <code>{watch.mode}</code> | Every {watch.interval_sec}s\n"
            f"Run <code>/test {watch.id}</code> to verify right away.",
            parse_mode="HTML",
        )

    @router.message(AddWatchForm.mode, F.text)
    async def fsm_mode(message: Message, state: FSMContext) -> None:
        mode = (message.text or "").strip().lower()
        if mode not in VALID_MODES:
            await message.answer("Invalid mode. Reply with: keyword_appear, keyword_disappear, value, or rss.")
            return
        await state.update_data(mode=mode)
        await state.set_state(AddWatchForm.url)
        await message.answer("Send the http:// or https:// URL to monitor:")

    @router.message(AddWatchForm.url, F.text)
    async def fsm_url(message: Message, state: FSMContext) -> None:
        url = (message.text or "").strip()
        try:
            validate_url_ssrf(url, allow_private=settings.allow_private_networks)
        except SSRFError as exc:
            await message.answer(f"❌ Blocked or invalid URL: {html.escape(str(exc))}", parse_mode="HTML")
            return
        data = await state.get_data()
        await state.update_data(url=url)
        if data["mode"] == "rss":
            await state.update_data(pattern="", operator="", threshold=None)
            await state.set_state(AddWatchForm.interval)
            await message.answer(f"Check interval in seconds (min {settings.min_interval_sec}, default {settings.default_interval_sec}):")
            return
        await state.set_state(AddWatchForm.pattern)
        if data["mode"] == "value":
            await message.answer("Send extraction pattern (e.g. <code>json:data.price</code> or regex <code>price:\\s*([0-9.]+)</code>):", parse_mode="HTML")
        else:
            await message.answer("Send keyword substring or regex prefixed with <code>re:</code>:", parse_mode="HTML")

    @router.message(AddWatchForm.pattern, F.text)
    async def fsm_pattern(message: Message, state: FSMContext) -> None:
        pattern = (message.text or "").strip()
        if not pattern:
            await message.answer("Pattern cannot be empty.")
            return
        data = await state.get_data()
        await state.update_data(pattern=pattern)
        if data["mode"] == "value":
            await state.set_state(AddWatchForm.rule)
            await message.answer("Send threshold rule (e.g. <code>&lt; 99.5</code>, <code>&gt;= 1000</code>, or <code>changed</code>):", parse_mode="HTML")
            return
        await state.update_data(operator="", threshold=None)
        await state.set_state(AddWatchForm.interval)
        await message.answer(f"Check interval in seconds (min {settings.min_interval_sec}, default {settings.default_interval_sec}):")

    @router.message(AddWatchForm.rule, F.text)
    async def fsm_rule(message: Message, state: FSMContext) -> None:
        parts = (message.text or "").strip().split()
        if not parts:
            await message.answer("Send rule like '< 100' or 'changed'.")
            return
        op = parts[0].lower()
        if op not in VALID_OPERATORS or not op:
            await message.answer("Operator must be one of: <, >, <=, >=, changed")
            return
        threshold: float | None = None
        if op != "changed":
            if len(parts) < 2:
                await message.answer("Provide a numeric threshold after the operator, e.g. '< 100'.")
                return
            try:
                threshold = float(parts[1])
            except ValueError:
                await message.answer("Threshold must be a number.")
                return
        await state.update_data(operator=op, threshold=threshold)
        await state.set_state(AddWatchForm.interval)
        await message.answer(f"Check interval in seconds (min {settings.min_interval_sec}, default {settings.default_interval_sec}):")

    @router.message(AddWatchForm.interval, F.text)
    async def fsm_interval(message: Message, state: FSMContext) -> None:
        raw = (message.text or "").strip()
        if raw.lower() in {"default", "-"}:
            interval_sec = settings.default_interval_sec
        elif raw.isdigit():
            interval_sec = max(settings.min_interval_sec, int(raw))
        else:
            await message.answer("Enter a positive integer (seconds) or 'default'.")
            return
        await state.update_data(interval_sec=interval_sec)
        await state.set_state(AddWatchForm.name)
        await message.answer("Give this watch a short label (or send '-' to auto-name):")

    @router.message(AddWatchForm.name, F.text)
    async def fsm_name(message: Message, state: FSMContext) -> None:
        user_id = message.from_user.id if message.from_user else None
        if user_id is None:
            await state.clear()
            return
        data = await state.get_data()
        raw_name = (message.text or "").strip()
        host = urlparse(data["url"]).hostname or "watch"
        name = f"{data['mode']}:{host}" if raw_name in {"", "-"} else raw_name
        watch = db.create_watch(
            owner_id=user_id,
            name=name,
            url=data["url"],
            mode=data["mode"],
            pattern=data.get("pattern", ""),
            operator=data.get("operator", ""),
            threshold=data.get("threshold"),
            interval_sec=data["interval_sec"],
            cooldown_sec=settings.default_cooldown_sec,
        )
        await state.clear()
        await message.answer(
            f"✅ Created watch <b>#{watch.id}</b> ({html.escape(watch.name)})\n"
            f"Run <code>/test {watch.id}</code> to verify right away.",
            parse_mode="HTML",
        )

    @router.message(Command("list"))
    async def cmd_list(message: Message) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            await message.answer("⛔ Access restricted.")
            return
        watches = db.list_watches(owner_id=user_id)
        if not watches:
            await message.answer("No watches yet. Use /add to create one.")
            return
        lines = ["<b>Your watches:</b>"]
        for w in watches:
            badge = "⏸" if w.paused else ("⚠️" if w.consecutive_errors > 0 else "🟢")
            rule = f" | <code>{html.escape(w.pattern)}</code>" if w.pattern else ""
            if w.mode == "value":
                cond = w.operator if w.operator == "changed" else f"{w.operator} {w.threshold:g}"
                rule += f" ({html.escape(cond)})"
            lines.append(
                f"{badge} <b>#{w.id}</b> {html.escape(w.name)} [{w.mode}, {w.interval_sec}s]{rule}\n"
                f"   {html.escape(w.url)}"
            )
        await message.answer("\n".join(lines), parse_mode="HTML", disable_web_page_preview=True)

    def _parse_watch_id(command: CommandObject) -> int | None:
        raw = (command.args or "").strip()
        return int(raw) if raw.isdigit() else None

    @router.message(Command("pause"))
    async def cmd_pause(message: Message, command: CommandObject) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        watch_id = _parse_watch_id(command)
        if watch_id is None:
            await message.answer("Usage: /pause <id>")
            return
        ok = db.set_paused(watch_id, user_id, paused=True)
        await message.answer(f"⏸ Paused watch #{watch_id}." if ok else f"Watch #{watch_id} not found.")

    @router.message(Command("resume"))
    async def cmd_resume(message: Message, command: CommandObject) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        watch_id = _parse_watch_id(command)
        if watch_id is None:
            await message.answer("Usage: /resume <id>")
            return
        ok = db.set_paused(watch_id, user_id, paused=False)
        await message.answer(f"▶️ Resumed watch #{watch_id}." if ok else f"Watch #{watch_id} not found.")

    @router.message(Command("remove"))
    async def cmd_remove(message: Message, command: CommandObject) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        watch_id = _parse_watch_id(command)
        if watch_id is None:
            await message.answer("Usage: /remove <id>")
            return
        ok = db.delete_watch(watch_id, user_id)
        await message.answer(f"🗑 Removed watch #{watch_id}." if ok else f"Watch #{watch_id} not found.")

    @router.message(Command("test"))
    async def cmd_test(message: Message, command: CommandObject) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        watch_id = _parse_watch_id(command)
        if watch_id is None:
            await message.answer("Usage: /test <id>")
            return
        watch = db.get_watch(watch_id, owner_id=user_id)
        if not watch:
            await message.answer(f"Watch #{watch_id} not found.")
            return
        outcome = await checker.check_watch(watch, manual=True)
        if outcome.alert_text:
            await message.answer(outcome.alert_text, parse_mode="HTML", disable_web_page_preview=True)
        else:
            await message.answer(
                f"🔍 <b>Test #{watch.id}</b>: {html.escape(outcome.summary)}",
                parse_mode="HTML",
            )

    @router.message(Command("setchannel"))
    async def cmd_setchannel(message: Message, command: CommandObject) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        raw = (command.args or "").strip().lower()
        if not raw:
            current = db.get_target_chat(user_id)
            dest = f"<code>{current}</code>" if current else "DM (direct messages)"
            await message.answer(f"Current alert target: {dest}\nUsage: /setchannel <chat_id|dm>", parse_mode="HTML")
            return
        if raw in {"dm", "0", "none", "reset"}:
            db.set_target_chat(user_id, None)
            await message.answer("✅ Alerts routed back to your DM.")
            return
        try:
            chat_id = int(raw)
        except ValueError:
            await message.answer("Provide a numeric Telegram chat_id (e.g. -1001234567890) or 'dm'.")
            return
        db.set_target_chat(user_id, chat_id)
        await message.answer(f"✅ Alerts routed to chat <code>{chat_id}</code>. Make sure the bot is an admin there.", parse_mode="HTML")

    @router.message(Command("status"))
    async def cmd_status(message: Message) -> None:
        user_id = message.from_user.id if message.from_user else None
        if not _is_authorized(user_id) or user_id is None:
            return
        stats = db.get_stats(owner_id=user_id)
        target = db.get_target_chat(user_id)
        target_label = str(target) if target is not None else "DM"
        await message.answer(
            "📈 <b>Monitor Status</b>\n"
            f"• Total watches: <b>{stats['total']}</b>\n"
            f"• Active: <b>{stats['active']}</b> | Paused: <b>{stats['paused']}</b> | Errors: <b>{stats['failing']}</b>\n"
            f"• Alert target: <code>{html.escape(target_label)}</code>\n"
            f"• SSRF protection: <b>{'disabled' if settings.allow_private_networks else 'enabled'}</b>",
            parse_mode="HTML",
        )

    return router
