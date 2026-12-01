"""SQLite-backed persistence for captured flows.

Schema v2 keeps every v1 column (the Corvex console reads them by name) and
adds the raw entity bytes, transport metadata, tags/notes and a WebSocket
message table. Opening a v1 store migrates it in place (``ALTER TABLE ADD
COLUMN`` only — nothing is rewritten or dropped).

The store runs in WAL mode so the capture proxy (writer) and the console
(read-only readers) never block each other. One ``FlowStore`` may be shared by
several threads; writes are serialised by a lock.
"""
from __future__ import annotations

import base64
import json
import sqlite3
import threading
from pathlib import Path
from typing import Iterator, Optional

from .models import CapturedRequest, CapturedResponse, Flow, WsMessage

DEFAULT_BODY_CAP = 5 * 1024 * 1024  # 5 MB of text per body for analysis
SCHEMA_VERSION = 2

_SCHEMA_V1 = """
CREATE TABLE IF NOT EXISTS flows (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    ts            REAL,
    method        TEXT,
    scheme        TEXT,
    host          TEXT,
    port          INTEGER,
    path          TEXT,
    url           TEXT,
    status        INTEGER,
    mime          TEXT,
    duration_ms   REAL,
    req_query     TEXT,
    req_headers   TEXT,
    req_body      TEXT,
    req_trunc     INTEGER,
    resp_headers  TEXT,
    resp_body     TEXT,
    resp_trunc    INTEGER,
    resp_reason   TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(host);
CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(status);
CREATE INDEX IF NOT EXISTS idx_flows_path ON flows(path);
"""

# v2 additions: (column, type)
_V2_COLUMNS = [
    ("source", "TEXT"), ("error", "TEXT"), ("edited", "INTEGER"), ("client", "TEXT"),
    ("tags", "TEXT"), ("notes", "TEXT"), ("req_version", "TEXT"), ("resp_version", "TEXT"),
    ("req_raw", "BLOB"), ("resp_raw", "BLOB"), ("req_size", "INTEGER"),
    ("resp_size", "INTEGER"), ("resp_ts", "REAL"),
]

_SCHEMA_V2_EXTRA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS ws_messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id    INTEGER,
    ts         REAL,
    direction  TEXT,
    opcode     INTEGER,
    payload    TEXT,
    length     INTEGER,
    truncated  INTEGER
);
CREATE INDEX IF NOT EXISTS idx_ws_flow ON ws_messages(flow_id);
"""


class FlowStore:
    def __init__(self, path: str = ":memory:", body_cap: int = DEFAULT_BODY_CAP,
                 raw_cap: Optional[int] = None):
        """``body_cap`` bounds the text copy kept for analysis; ``raw_cap``
        bounds the raw entity bytes kept for faithful replay/export (defaults to
        ``body_cap``; 0 disables raw storage)."""
        self.path = path
        self.body_cap = body_cap
        self.raw_cap = body_cap if raw_cap is None else raw_cap
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(path, timeout=10.0, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if path != ":memory:":
            try:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA synchronous=NORMAL")
            except sqlite3.Error:
                pass
        self._migrate()

    # -- schema ----------------------------------------------------------------
    def _migrate(self) -> None:
        with self._lock:
            c = self._conn
            c.executescript(_SCHEMA_V1)
            have = {r[1] for r in c.execute("PRAGMA table_info(flows)")}
            for col, typ in _V2_COLUMNS:
                if col not in have:
                    c.execute(f"ALTER TABLE flows ADD COLUMN {col} {typ}")
            c.executescript(_SCHEMA_V2_EXTRA)
            c.execute("INSERT INTO meta(key, value) VALUES('schema_version', ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                      (str(SCHEMA_VERSION),))
            c.commit()

    # -- write -----------------------------------------------------------------
    def _cap(self, body: str) -> tuple[str, bool]:
        if body and len(body) > self.body_cap:
            return body[: self.body_cap], True
        return body or "", False

    def _cap_raw(self, raw: Optional[bytes]) -> Optional[bytes]:
        if raw is None or not self.raw_cap:
            return None
        return bytes(raw[: self.raw_cap])

    def save_flow(self, flow: Flow) -> int:
        req, resp = flow.request, flow.response
        req_body, req_trunc = self._cap(req.body)
        resp_body, resp_trunc = (self._cap(resp.body) if resp else ("", False))
        row = (
            req.timestamp, req.method, req.scheme, req.host, req.port, req.path,
            req.url, resp.status_code if resp else None,
            resp.mime if resp else "", flow.duration_ms,
            json.dumps(req.query), json.dumps(req.headers),
            req_body, int(req_trunc or req.body_truncated),
            json.dumps(resp.headers) if resp else "[]",
            resp_body, int(resp_trunc or (resp.body_truncated if resp else False)),
            resp.reason if resp else "",
            flow.source, flow.error or "", int(bool(flow.edited)), flow.client or "",
            json.dumps(flow.tags or []), flow.notes or "",
            req.http_version, resp.http_version if resp else None,
            self._cap_raw(req.body_raw), self._cap_raw(resp.body_raw) if resp else None,
            req.body_size if req.body_size is not None else len((req.body or "").encode("utf-8", "replace")),
            (resp.body_size if resp.body_size is not None else len((resp.body or "").encode("utf-8", "replace"))) if resp else None,
            resp.timestamp if resp else None,
        )
        with self._lock:
            cur = self._conn.execute(
                """INSERT INTO flows (ts, method, scheme, host, port, path, url, status,
                       mime, duration_ms, req_query, req_headers, req_body, req_trunc,
                       resp_headers, resp_body, resp_trunc, resp_reason,
                       source, error, edited, client, tags, notes, req_version,
                       resp_version, req_raw, resp_raw, req_size, resp_size, resp_ts)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                row)
            self._conn.commit()
            fid = cur.lastrowid
        flow.id = fid
        return fid

    def save_ws_messages(self, flow_id: int, messages: list[WsMessage]) -> None:
        if not messages:
            return
        with self._lock:
            self._conn.executemany(
                "INSERT INTO ws_messages (flow_id, ts, direction, opcode, payload, length, truncated) "
                "VALUES (?,?,?,?,?,?,?)",
                [(flow_id, m.timestamp, m.direction, m.opcode, m.payload, m.length,
                  int(m.truncated)) for m in messages])
            self._conn.commit()

    def set_tags(self, flow_id: int, tags: list[str]) -> None:
        with self._lock:
            self._conn.execute("UPDATE flows SET tags=? WHERE id=?",
                               (json.dumps(sorted(set(tags))), flow_id))
            self._conn.commit()

    def set_notes(self, flow_id: int, notes: str) -> None:
        with self._lock:
            self._conn.execute("UPDATE flows SET notes=? WHERE id=?", (notes, flow_id))
            self._conn.commit()

    # -- read ------------------------------------------------------------------
    @staticmethod
    def _col(row: sqlite3.Row, name: str, default=None):
        try:
            v = row[name]
        except (IndexError, KeyError):
            return default
        return default if v is None else v

    def _row_to_flow(self, row: sqlite3.Row) -> Flow:
        col = self._col
        req = CapturedRequest(
            method=row["method"], url=row["url"], scheme=row["scheme"],
            host=row["host"], port=row["port"], path=row["path"],
            query=[tuple(x) for x in json.loads(row["req_query"] or "[]")],
            headers=[tuple(x) for x in json.loads(row["req_headers"] or "[]")],
            body=row["req_body"] or "", body_truncated=bool(row["req_trunc"]),
            timestamp=row["ts"] or 0.0,
            http_version=col(row, "req_version", "HTTP/1.1"),
            body_raw=col(row, "req_raw"), body_size=col(row, "req_size"),
        )
        resp = None
        if row["status"] is not None:
            resp = CapturedResponse(
                status_code=row["status"], reason=row["resp_reason"] or "",
                headers=[tuple(x) for x in json.loads(row["resp_headers"] or "[]")],
                body=row["resp_body"] or "", body_truncated=bool(row["resp_trunc"]),
                mime=row["mime"] or "",
                timestamp=col(row, "resp_ts", 0.0),
                http_version=col(row, "resp_version", "HTTP/1.1"),
                body_raw=col(row, "resp_raw"), body_size=col(row, "resp_size"),
            )
        try:
            tags = json.loads(col(row, "tags", "[]") or "[]")
        except ValueError:
            tags = []
        return Flow(request=req, response=resp, id=row["id"],
                    duration_ms=row["duration_ms"] or 0.0,
                    source=col(row, "source", "capture"), error=col(row, "error", ""),
                    edited=bool(col(row, "edited", 0)), client=col(row, "client", ""),
                    tags=tags, notes=col(row, "notes", ""))

    def iter_flows(self, host: Optional[str] = None) -> Iterator[Flow]:
        q = "SELECT * FROM flows"
        args: tuple = ()
        if host:
            q += " WHERE host = ?"
            args = (host,)
        q += " ORDER BY id"
        with self._lock:
            rows = self._conn.execute(q, args).fetchall()
        for row in rows:
            yield self._row_to_flow(row)

    def get_flow(self, flow_id: int) -> Optional[Flow]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
        return self._row_to_flow(row) if row else None

    def ws_messages(self, flow_id: int) -> list[WsMessage]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM ws_messages WHERE flow_id=? ORDER BY id", (flow_id,)).fetchall()
        return [WsMessage(direction=r["direction"], opcode=r["opcode"], payload=r["payload"],
                          length=r["length"], truncated=bool(r["truncated"]),
                          timestamp=r["ts"]) for r in rows]

    def search(self, host: Optional[str] = None, method: Optional[str] = None,
               status: Optional[str] = None, mime: Optional[str] = None,
               text: Optional[str] = None, source: Optional[str] = None,
               tag: Optional[str] = None, limit: int = 500, offset: int = 0) -> list[dict]:
        """HTTP-history filter. ``status`` accepts "200" or a class "4xx";
        ``text`` matches URL, request body or response body (substring)."""
        clauses, args = [], []
        if host:
            clauses.append("host = ?"); args.append(host)
        if method:
            clauses.append("method = ?"); args.append(method.upper())
        if status:
            s = str(status).strip().lower()
            if s.endswith("xx") and s[:1].isdigit():
                lo = int(s[0]) * 100
                clauses.append("status >= ? AND status < ?"); args += [lo, lo + 100]
            elif s.isdigit():
                clauses.append("status = ?"); args.append(int(s))
        if mime:
            clauses.append("mime LIKE ?"); args.append(f"%{mime}%")
        if source:
            clauses.append("source = ?"); args.append(source)
        if tag:
            clauses.append("tags LIKE ?"); args.append(f'%"{tag}"%')
        if text:
            clauses.append("(instr(url, ?) > 0 OR instr(req_body, ?) > 0 OR instr(resp_body, ?) > 0)")
            args += [text, text, text]
        q = "SELECT id, ts, method, host, path, url, status, mime, duration_ms, resp_size, source, tags FROM flows"
        if clauses:
            q += " WHERE " + " AND ".join(clauses)
        q += " ORDER BY id LIMIT ? OFFSET ?"
        args += [int(limit), int(offset)]
        with self._lock:
            rows = self._conn.execute(q, args).fetchall()
        return [{"id": r["id"], "ts": r["ts"], "method": r["method"], "host": r["host"],
                 "path": r["path"], "url": r["url"], "status": r["status"], "mime": r["mime"],
                 "duration_ms": r["duration_ms"], "size": r["resp_size"],
                 "source": r["source"], "tags": json.loads(r["tags"] or "[]")} for r in rows]

    def summaries(self, limit: int = 500) -> list[dict]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, method, host, path, status FROM flows ORDER BY id LIMIT ?",
                (limit,)).fetchall()
        return [{"id": r["id"], "method": r["method"], "host": r["host"],
                 "path": r["path"], "status": r["status"]} for r in rows]

    def count(self) -> int:
        with self._lock:
            return self._conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0]

    def hosts(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._conn.execute(
                "SELECT DISTINCT host FROM flows ORDER BY host") if r[0]]

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass


def raw_body_bytes(flow_part) -> bytes:
    """The exact entity bytes of a captured request/response when stored, else
    the text body re-encoded as UTF-8."""
    raw = getattr(flow_part, "body_raw", None)
    if raw is not None:
        return bytes(raw)
    return (getattr(flow_part, "body", "") or "").encode("utf-8")


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
