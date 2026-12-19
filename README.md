# 🔔 Web Monitor Alert Bot

**Self-hosted Telegram bot that watches any webpage, price, stock, or RSS feed — zero paid APIs.**

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![Telegram Bot](https://img.shields.io/badge/Telegram-aiogram%20v3-26A5E4?logo=telegram&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED?logo=docker&logoColor=white)
![Paid APIs](https://img.shields.io/badge/Paid%20APIs-%240-22c55e)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

<p align="center">
  <a href="https://t.me/ernest_bots_demo_bot">
    <img src="https://ernest-kostevich.vercel.app/demos/monitor-demo.gif" alt="Web Monitor Alert Bot Live Demo" width="680" />
  </a>
</p>

<p align="center">
  <a href="https://t.me/ernest_bots_demo_bot"><strong>🚀 Try Live Interactive Demo Bot (@ernest_bots_demo_bot)</strong></a>
  &nbsp;·&nbsp;
  <a href="https://ernest-kostevich.vercel.app/demos/web-monitor-alert-bot-demo.mp4"><strong>🎬 Watch HD MP4 (0:22)</strong></a>
  &nbsp;·&nbsp;
  <a href="https://t.me/ErnKostevich"><strong>💬 Order Turnkey ($79–$149)</strong></a>
</p>

> 🚀 **[Try the Live Demo →](https://t.me/ernest_bots_demo_bot)** [@ernest_bots_demo_bot](https://t.me/ernest_bots_demo_bot): a live 24/7 interactive Telegram showcase (EN/RU: booking, shop, alerts).
>
> 💬 **Need a custom bot?** Message [@ErnKostevich](https://t.me/ErnKostevich).

Get a Telegram ping the moment a product is back in stock, a price drops below your target, a JSON API value changes, or a feed publishes something new. Alerts go to your DM or any channel/group. Only two dependencies: `aiogram` and `aiohttp`.

---

## ✨ Features

| Watch type | What it does |
|---|---|
| `keyword_appear` | Alerts when a keyword appears on a page (case-insensitive substring, or regex with `re:...`) |
| `keyword_disappear` | Alerts when a keyword disappears, e.g. "sold out" is gone |
| `value` | Extracts a number via JSON dot-path (`json:data.price.usd`) or regex capture group; alerts on `<`, `>`, `<=`, `>=` or `changed` |
| `rss` | RSS/Atom watcher: seeds existing entries on first run, then alerts only on new items (deduplicated in SQLite) |

**Production safety built in:**
- 🛡️ **SSRF protection**: blocks localhost, private, loopback, link-local and reserved IPs on the first request *and* on every redirect hop (`ALLOW_PRIVATE_NETWORKS=false`).
- 🔁 Per-watch alert cooldowns + content-hash deduplication, so no alert spam.
- 📉 Exponential backoff on HTTP/network errors (capped by `MAX_BACKOFF_SEC`).
- 🔒 Token-redacting log filter: `BOT_TOKEN` never lands in logs.
- 🧱 Response size limit, request timeout, concurrency limit and per-user watch cap.
- 🐳 Docker image runs as a non-root user.
- ✅ Unit tests included (`tests/test_core.py`).

---

## 🤖 Commands

| Command | Description |
|---|---|
| `/start`, `/help` | Help and examples |
| `/add` | Interactive setup wizard, or a one-liner (see below) |
| `/cancel` | Cancel the wizard |
| `/list` | All watches and their health |
| `/pause <id>` / `/resume <id>` | Pause or resume a watch |
| `/remove <id>` | Delete a watch |
| `/test <id>` | Run an immediate manual check |
| `/setchannel <chat_id\|dm>` | Route alerts to a channel/group, or back to DM |
| `/status` | Active, paused and failing watches |

**One-liner examples:**
```text
/add rss https://blog.example.com/feed.xml 600 "Tech Blog"
/add keyword_appear https://shop.example.com/item "in stock" 300 "Restock"
/add keyword_disappear https://shop.example.com/item "sold out" 300
/add value https://api.example.com/ticker json:price < 100 120 "Price Drop"
/add value https://api.example.com/stats json:users.count changed 600
```

---

## 🚀 Quick Start

**Local (Python 3.11+):**
```bash
cp .env.example .env
# Edit .env and set BOT_TOKEN (from @BotFather)
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

**Docker:**
```bash
docker build -t web-monitor-alert-bot .
docker run -d --name web-monitor --env-file .env -v "$(pwd)/data:/app/data" web-monitor-alert-bot
```

**Tests:**
```bash
python3 -m unittest discover -s tests -v
```

---

## ⚙️ Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `BOT_TOKEN` | — | **Required.** Token from @BotFather |
| `ADMIN_USER_IDS` | empty | Comma-separated user IDs allowed to control the bot (empty = any user manages their own private watches) |
| `DB_PATH` | `data/monitor.db` | SQLite database (WAL mode) |
| `DEFAULT_INTERVAL_SEC` / `MIN_INTERVAL_SEC` | 300 / 30 | Check interval defaults |
| `DEFAULT_COOLDOWN_SEC` | 600 | Alert cooldown |
| `POLL_TICK_SEC` | 10 | Scheduler tick |
| `MAX_BACKOFF_SEC` | 3600 | Backoff cap |
| `HTTP_TIMEOUT_SEC` / `MAX_RESPONSE_BYTES` | 15 / 2000000 | Fetcher limits |
| `MAX_CONCURRENCY` / `MAX_WATCHES_PER_USER` | 5 / 25 | Load limits |
| `HTTP_USER_AGENT` | `WebMonitorAlertBot/1.0` | User-Agent header |
| `ALLOW_PRIVATE_NETWORKS` | `false` | Keep `false` in production (SSRF protection) |
| `LOG_LEVEL` | `INFO` | Logging level |

---

## 🧩 Architecture

```text
main.py               # entry point: settings, logging, DB, bot + scheduler
bot/config.py         # .env settings with safe defaults
bot/handlers.py       # aiogram v3 commands + /add wizard
bot/checker.py        # SSRF-safe HTTP fetch, scheduling, backoff, watch evaluation
bot/extractors.py     # keyword/regex, JSON dot-path, RSS/Atom parsing, URL validation
bot/db.py             # SQLite (WAL): watches, feed dedupe, channel routing
bot/logging_setup.py  # token-redacting log filter
tests/test_core.py    # unit tests
```

Flow: **scheduler tick → fetch (SSRF check per hop) → extract → evaluate condition → dedupe/cooldown → Telegram alert**.

---

## 📄 License

[MIT](LICENSE) © 2026 Ernest Kostevich. Free to use, modify and ship commercially.

---

## 💼 Need it customized or deployed in 24h?

This repo is a free starter. If you'd rather have it working for *your* sites today:

| Service | Price | Delivery |
|---|---|---|
| Custom selectors / multi-site rules / VPS deployment | **from $39** | 24h |
| Full turnkey Telegram bot from **9 ready templates** (AI autoposter, Stars/USDT paywall, crypto wallet tracker, AI support & lead bot, web/price monitor, booking & reminders, channel analytics, Telegram shop & orders, Mini App admin) | **$79–$149** | 24–72h |

💳 **Payment:** USDT or Telegram Stars (no Stripe required). Full source code is yours.

👉 **DM [@ErnKostevich](https://t.me/ErnKostevich)** · Portfolio: [ernest-kostevich.vercel.app](https://ernest-kostevich.vercel.app) (EN) / [kostevich-ernest.vercel.app](https://kostevich-ernest.vercel.app) (RU)

⭐ If this saved you time, star the repo so others can find it.

---

## 🇷🇺 Коротко по-русски

Бесплатный self-hosted Telegram-бот: следит за страницами, ценами, наличием товара, JSON API и RSS/Atom и шлёт алерт в личку или канал. **$0 на API**, Python + SQLite + Docker.

**Нужно под ваши сайты или с деплоем?**
- Свои правила / несколько сайтов / деплой на VPS за 24 ч — **от 3 000 ₽**
- Готовый бот под ключ из 9 шаблонов за 24–72 ч — **5 000 – 9 000 ₽**
- Оплата: USDT / Telegram Stars / перевод, без Stripe

👉 Пишите **[@ErnKostevich](https://t.me/ErnKostevich)** · Портфолио: [kostevich-ernest.vercel.app](https://kostevich-ernest.vercel.app)
