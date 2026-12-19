"""SQLite (WAL mode) persistence for watches, feed deduplication, and channel routing."""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

VALID_MODES = frozenset({"keyword_appear", "keyword_disappear", "value", "rss"})
VALID_OPERATORS = frozenset({"", "<", ">", "<=", ">=", "changed"})


@dataclass(slots=True)
class Watch:
    id: int
    owner_id: int
    name: str
    url: str
    mode: str
    pattern: str
    operator: str
    threshold: float | None
    interval_sec: int
    cooldown_sec: int
    paused: bool
    last_checked_at: float | None
    next_check_at: float
    last_alert_at: float | None
    last_content_hash: str | None
    last_value: str | None
    last_match_state: int | None
    consecutive_errors: int
    last_error: str | None
    created_at: float


class Database:
    """Thread-safe SQLite store configured with WAL mode and foreign keys."""

    def __init__(self, db_path: str = "data/monitor.db") -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS watches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    owner_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    pattern TEXT NOT NULL DEFAULT '',
                    operator TEXT NOT NULL DEFAULT '',
                    threshold REAL,
                    interval_sec INTEGER NOT NULL DEFAULT 300,
                    cooldown_sec INTEGER NOT NULL DEFAULT 600,
                    paused INTEGER NOT NULL DEFAULT 0,
                    last_checked_at REAL,
                    next_check_at REAL NOT NULL DEFAULT 0,
                    last_alert_at REAL,
                    last_content_hash TEXT,
                    last_value TEXT,
                    last_match_state INTEGER,
                    consecutive_errors INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    created_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_watches_due
                    ON watches (paused, next_check_at);

                CREATE INDEX IF NOT EXISTS idx_watches_owner
                    ON watches (owner_id);

                CREATE TABLE IF NOT EXISTS seen_entries (
                    watch_id INTEGER NOT NULL,
                    entry_key TEXT NOT NULL,
                    seen_at REAL NOT NULL,
                    PRIMARY KEY (watch_id, entry_key),
                    FOREIGN KEY (watch_id) REFERENCES watches(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS user_settings (
                    owner_id INTEGER PRIMARY KEY,
                    target_chat_id INTEGER,
                    updated_at REAL NOT NULL
                );
                """
            )

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _row_to_watch(row: sqlite3.Row) -> Watch:
        return Watch(
            id=int(row["id"]),
            owner_id=int(row["owner_id"]),
            name=str(row["name"]),
            url=str(row["url"]),
            mode=str(row["mode"]),
            pattern=str(row["pattern"]),
            operator=str(row["operator"]),
            threshold=float(row["threshold"]) if row["threshold"] is not None else None,
            interval_sec=int(row["interval_sec"]),
            cooldown_sec=int(row["cooldown_sec"]),
            paused=bool(row["paused"]),
            last_checked_at=float(row["last_checked_at"]) if row["last_checked_at"] is not None else None,
            next_check_at=float(row["next_check_at"]),
            last_alert_at=float(row["last_alert_at"]) if row["last_alert_at"] is not None else None,
            last_content_hash=row["last_content_hash"],
            last_value=row["last_value"],
            last_match_state=int(row["last_match_state"]) if row["last_match_state"] is not None else None,
            consecutive_errors=int(row["consecutive_errors"]),
            last_error=row["last_error"],
            created_at=float(row["created_at"]),
        )

    def create_watch(
        self,
        owner_id: int,
        name: str,
        url: str,
        mode: str,
        pattern: str = "",
        operator: str = "",
        threshold: float | None = None,
        interval_sec: int = 300,
        cooldown_sec: int = 600,
        now: float | None = None,
    ) -> Watch:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if operator not in VALID_OPERATORS:
            raise ValueError(f"Unsupported operator: {operator}")
        ts = time.time() if now is None else now
        with self._conn:
            cur = self._conn.execute(
                """
                INSERT INTO watches (
                    owner_id, name, url, mode, pattern, operator, threshold,
                    interval_sec, cooldown_sec, paused, next_check_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    owner_id,
                    name.strip()[:120] or url[:60],
                    url.strip(),
                    mode,
                    pattern,
                    operator,
                    threshold,
                    interval_sec,
                    cooldown_sec,
                    ts,
                    ts,
                ),
            )
            watch_id = int(cur.lastrowid)
        watch = self.get_watch(watch_id)
        assert watch is not None
        return watch

    def get_watch(self, watch_id: int, owner_id: int | None = None) -> Watch | None:
        if owner_id is None:
            row = self._conn.execute("SELECT * FROM watches WHERE id = ?", (watch_id,)).fetchone()
        else:
            row = self._conn.execute(
                "SELECT * FROM watches WHERE id = ? AND owner_id = ?",
                (watch_id, owner_id),
            ).fetchone()
        return self._row_to_watch(row) if row else None

    def list_watches(self, owner_id: int | None = None) -> list[Watch]:
        if owner_id is None:
            rows = self._conn.execute("SELECT * FROM watches ORDER BY id ASC").fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM watches WHERE owner_id = ? ORDER BY id ASC",
                (owner_id,),
            ).fetchall()
        return [self._row_to_watch(r) for r in rows]

    def count_watches(self, owner_id: int) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS cnt FROM watches WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        return int(row["cnt"]) if row else 0

    def set_paused(self, watch_id: int, owner_id: int, paused: bool) -> bool:
        now = time.time()
        with self._conn:
            if paused:
                cur = self._conn.execute(
                    "UPDATE watches SET paused = 1 WHERE id = ? AND owner_id = ?",
                    (watch_id, owner_id),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE watches SET paused = 0, next_check_at = ?, consecutive_errors = 0 WHERE id = ? AND owner_id = ?",
                    (now, watch_id, owner_id),
                )
        return cur.rowcount > 0

    def delete_watch(self, watch_id: int, owner_id: int) -> bool:
        with self._conn:
            cur = self._conn.execute(
                "DELETE FROM watches WHERE id = ? AND owner_id = ?",
                (watch_id, owner_id),
            )
        return cur.rowcount > 0

    def due_watches(self, now: float | None = None, limit: int = 50) -> list[Watch]:
        ts = time.time() if now is None else now
        rows = self._conn.execute(
            """
            SELECT * FROM watches
            WHERE paused = 0 AND next_check_at <= ?
            ORDER BY next_check_at ASC
            LIMIT ?
            """,
            (ts, limit),
        ).fetchall()
        return [self._row_to_watch(r) for r in rows]

    def record_check_success(
        self,
        watch_id: int,
        checked_at: float,
        next_check_at: float,
        content_hash: str,
        last_value: str | None = None,
        last_match_state: int | None = None,
        alerted: bool = False,
    ) -> None:
        with self._conn:
            if alerted:
                self._conn.execute(
                    """
                    UPDATE watches
                    SET last_checked_at = ?,
                        next_check_at = ?,
                        last_alert_at = ?,
                        last_content_hash = ?,
                        last_value = ?,
                        last_match_state = ?,
                        consecutive_errors = 0,
                        last_error = NULL
                    WHERE id = ?
                    """,
                    (checked_at, next_check_at, checked_at, content_hash, last_value, last_match_state, watch_id),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE watches
                    SET last_checked_at = ?,
                        next_check_at = ?,
                        last_content_hash = ?,
                        last_value = ?,
                        last_match_state = ?,
                        consecutive_errors = 0,
                        last_error = NULL
                    WHERE id = ?
                    """,
                    (checked_at, next_check_at, content_hash, last_value, last_match_state, watch_id),
                )

    def record_check_error(
        self,
        watch_id: int,
        checked_at: float,
        next_check_at: float,
        consecutive_errors: int,
        error_message: str,
    ) -> None:
        with self._conn:
            self._conn.execute(
                """
                UPDATE watches
                SET last_checked_at = ?,
                    next_check_at = ?,
                    consecutive_errors = ?,
                    last_error = ?
                WHERE id = ?
                """,
                (checked_at, next_check_at, consecutive_errors, error_message[:500], watch_id),
            )

    def has_any_seen_entries(self, watch_id: int) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM seen_entries WHERE watch_id = ? LIMIT 1",
            (watch_id,),
        ).fetchone()
        return row is not None

    def filter_unseen_entries(self, watch_id: int, keys: Iterable[str]) -> list[str]:
        key_list = list(dict.fromkeys(keys))
        if not key_list:
            return []
        placeholders = ",".join("?" for _ in key_list)
        rows = self._conn.execute(
            f"SELECT entry_key FROM seen_entries WHERE watch_id = ? AND entry_key IN ({placeholders})",
            [watch_id, *key_list],
        ).fetchall()
        seen = {str(r["entry_key"]) for r in rows}
        return [k for k in key_list if k not in seen]

    def mark_entries_seen(self, watch_id: int, keys: Iterable[str], seen_at: float | None = None) -> None:
        ts = time.time() if seen_at is None else seen_at
        rows = [(watch_id, k, ts) for k in dict.fromkeys(keys)]
        if not rows:
            return
        with self._conn:
            self._conn.executemany(
                "INSERT OR IGNORE INTO seen_entries (watch_id, entry_key, seen_at) VALUES (?, ?, ?)",
                rows,
            )

    def set_target_chat(self, owner_id: int, target_chat_id: int | None) -> None:
        now = time.time()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO user_settings (owner_id, target_chat_id, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(owner_id) DO UPDATE SET
                    target_chat_id = excluded.target_chat_id,
                    updated_at = excluded.updated_at
                """,
                (owner_id, target_chat_id, now),
            )

    def get_target_chat(self, owner_id: int) -> int | None:
        row = self._conn.execute(
            "SELECT target_chat_id FROM user_settings WHERE owner_id = ?",
            (owner_id,),
        ).fetchone()
        if not row or row["target_chat_id"] is None:
            return None
        return int(row["target_chat_id"])

    def get_stats(self, owner_id: int | None = None) -> dict[str, int]:
        if owner_id is None:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN paused = 0 THEN 1 ELSE 0 END) AS active,
                    SUM(CASE WHEN paused = 1 THEN 1 ELSE 0 END) AS paused,
                    SUM(CASE WHEN consecutive_errors > 0 THEN 1 ELSE 0 END) AS failing
                FROM watches
                """
            ).fetchone()
        else:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN paused = 0 THEN 1 ELSE 0 END) AS active,
                    SUM(CASE WHEN paused = 1 THEN 1 ELSE 0 END) AS paused,
                    SUM(CASE WHEN consecutive_errors > 0 THEN 1 ELSE 0 END) AS failing
                FROM watches
                WHERE owner_id = ?
                """,
                (owner_id,),
            ).fetchone()
        return {
            "total": int(row["total"] or 0),
            "active": int(row["active"] or 0),
            "paused": int(row["paused"] or 0),
            "failing": int(row["failing"] or 0),
        }
