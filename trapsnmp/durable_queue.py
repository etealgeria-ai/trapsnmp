"""Disk-backed upstream FIFO. No network dependencies; one gateway process per DB."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path


class QueueFull(RuntimeError):
    """The queue cannot accept another item without discarding an existing one."""


class DurableQueue:
    def __init__(self, path, capacity: int = 100_000):
        self.path = Path(path)
        self.capacity = int(capacity)
        if self.capacity < 1:
            raise ValueError("queue capacity must be positive")

    @contextmanager
    def _db(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Do not change the existing gateway authentication or security policy.
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        db = sqlite3.connect(self.path, timeout=10.0)
        try:
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("""CREATE TABLE IF NOT EXISTS queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                endpoint TEXT NOT NULL, node_id TEXT NOT NULL,
                payload TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS queue_destination ON queue(endpoint,node_id,id)")
            db.execute("CREATE TABLE IF NOT EXISTS imports (digest TEXT PRIMARY KEY)")
            db.commit()
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def put(self, endpoint: str, node_id: str, payload: dict) -> str:
        if not endpoint or not node_id:
            raise ValueError("queue destination is incomplete")
        event_id = uuid.uuid4().hex
        encoded = json.dumps({**payload, "eventId": event_id}, separators=(",", ":"))
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] >= self.capacity:
                raise QueueFull(f"Upstream queue full ({self.capacity}); new trap not stored")
            db.execute("INSERT INTO queue(event_id,endpoint,node_id,payload) VALUES (?,?,?,?)",
                       (event_id, endpoint, node_id, encoded))
        return event_id

    def head(self, endpoint: str, node_id: str):
        with self._db() as db:
            return db.execute("SELECT id,payload FROM queue WHERE endpoint=? AND node_id=? ORDER BY id LIMIT 1",
                              (endpoint, node_id)).fetchone()

    def acknowledge(self, row_id: int):
        with self._db() as db:
            db.execute("DELETE FROM queue WHERE id=?", (row_id,))

    def counts(self, endpoint: str, node_id: str) -> tuple[int, int]:
        with self._db() as db:
            total = db.execute("SELECT COUNT(*) FROM queue").fetchone()[0]
            current = db.execute("SELECT COUNT(*) FROM queue WHERE endpoint=? AND node_id=?",
                                 (endpoint, node_id)).fetchone()[0]
        return total, current

    def import_legacy(self, path, endpoint: str, node_id: str) -> int:
        """Explicit one-time migration. Old JSON lacked destination identity."""
        if not endpoint or not node_id:
            raise ValueError("explicit legacy destination required")
        raw = Path(path).read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        items = json.loads(raw)
        if not isinstance(items, list) or not all(isinstance(x, str) for x in items):
            raise ValueError("legacy file is not a list of JSON strings")
        decoded = [json.loads(x) for x in items]
        if not all(isinstance(x, dict) for x in decoded):
            raise ValueError("legacy payloads must be JSON objects")
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT 1 FROM imports WHERE digest=?", (digest,)).fetchone():
                return 0
            if db.execute("SELECT COUNT(*) FROM queue").fetchone()[0] + len(decoded) > self.capacity:
                raise QueueFull("legacy import would exceed queue capacity")
            for payload in decoded:
                event_id = uuid.uuid4().hex
                encoded = json.dumps({**payload, "eventId": event_id}, separators=(",", ":"))
                db.execute("INSERT INTO queue(event_id,endpoint,node_id,payload) VALUES (?,?,?,?)",
                           (event_id, endpoint, node_id, encoded))
            db.execute("INSERT INTO imports(digest) VALUES (?)", (digest,))
        return len(decoded)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Import legacy JSON queue before gateway startup")
    parser.add_argument("--database", required=True)
    parser.add_argument("--legacy", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--node-id", required=True)
    parser.add_argument("--capacity", type=int, default=100_000)
    args = parser.parse_args()
    queue = DurableQueue(args.database, args.capacity)
    print(f"Imported {queue.import_legacy(args.legacy, args.endpoint, args.node_id)} messages")
