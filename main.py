"""Entry point for Web, JSON API & RSS/Atom Monitor Alert Bot."""

from __future__ import annotations

import asyncio
import logging
import signal

from aiogram import Bot, Dispatcher
from aiogram.fsm.storage.memory import MemoryStorage

from bot.checker import WatchChecker, run_poll_loop
from bot.config import Settings
from bot.db import Database
from bot.handlers import build_router
from bot.logging_setup import setup_logging

logger = logging.getLogger(__name__)


async def main() -> None:
    settings = Settings.from_env()
    setup_logging(level=settings.log_level, secrets=[settings.bot_token])

    db = Database(settings.db_path)
    checker = WatchChecker(db=db, settings=settings)

    bot = Bot(token=settings.bot_token)
    dp = Dispatcher(storage=MemoryStorage())
    dp.include_router(build_router(db=db, checker=checker, settings=settings))

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    poll_task = asyncio.create_task(
        run_poll_loop(bot=bot, db=db, checker=checker, settings=settings, stop_event=stop_event),
        name="watch-poll-loop",
    )

    logger.info("Web Monitor Alert Bot started (db=%s, ssrf_guard=%s)", settings.db_path, not settings.allow_private_networks)
    try:
        await dp.start_polling(bot)
    finally:
        stop_event.set()
        poll_task.cancel()
        try:
            await poll_task
        except asyncio.CancelledError:
            pass
        await bot.session.close()
        db.close()
        logger.info("Shutdown complete.")


if __name__ == "__main__":
    asyncio.run(main())
