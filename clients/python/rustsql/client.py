"""Exhaustive Python `sqlite3` / DB-API 2.0 drop-in driver for RustSQL (`rustsql://`).

- Local paths / `:memory:` -> transparently delegates to Python's built-in `sqlite3`.
- `rustsql://user:pass@host:6330/db` -> connects remotely to a RustSQL server over TCP.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import re
import socket
import sqlite3 as _stdlib_sqlite3
import ssl
import struct
import tempfile
import threading
from collections.abc import Mapping
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, unquote, urlparse

# DB-API 2.0 module globals
apilevel = "2.0"
threadsafety = 1
paramstyle = "qmark"

sqlite_version = _stdlib_sqlite3.sqlite_version
sqlite_version_info = _stdlib_sqlite3.sqlite_version_info
PARSE_DECLTYPES = _stdlib_sqlite3.PARSE_DECLTYPES
PARSE_COLNAMES = _stdlib_sqlite3.PARSE_COLNAMES
LEGACY_TRANSACTION_CONTROL = getattr(_stdlib_sqlite3, "LEGACY_TRANSACTION_CONTROL", -1)

Binary = _stdlib_sqlite3.Binary
Date = _stdlib_sqlite3.Date
Time = _stdlib_sqlite3.Time
Timestamp = _stdlib_sqlite3.Timestamp
DateFromTicks = _stdlib_sqlite3.DateFromTicks
TimeFromTicks = _stdlib_sqlite3.TimeFromTicks
TimestampFromTicks = _stdlib_sqlite3.TimestampFromTicks
complete_statement = _stdlib_sqlite3.complete_statement
register_adapter = _stdlib_sqlite3.register_adapter
register_converter = _stdlib_sqlite3.register_converter

# Re-export SQLITE_* constants from stdlib sqlite3
SQLITE_CONSTANTS: Dict[str, Any] = {
    k: getattr(_stdlib_sqlite3, k)
    for k in dir(_stdlib_sqlite3)
    if k.startswith("SQLITE_")
}

# Wire protocol constants
PROTO_VERSION = 1
FRAME_MAGIC = b"RS"
MAX_PAYLOAD_LEN = 64 * 1024 * 1024
FLAG_COMPRESSED = 0x01
FLAG_ARROW_IPC = 0x02
FLAG_MORE = 0x04

_UNSET = object()
_VALID_ISOLATION_LEVELS = {None, "", "DEFERRED", "IMMEDIATE", "EXCLUSIVE"}


def _validate_isolation_level(val: Optional[str]) -> Optional[str]:
    if val is None:
        return None
    if not isinstance(val, str):
        raise TypeError(f"isolation_level must be str or None, not {type(val).__name__}")
    norm = val.strip().upper()
    if norm not in ("", "DEFERRED", "IMMEDIATE", "EXCLUSIVE"):
        raise ValueError(
            f"Invalid isolation_level {val!r}: expected None, '', 'DEFERRED', 'IMMEDIATE', or 'EXCLUSIVE'"
        )
    return norm

MSG_AUTH_HELLO = 0x01
MSG_AUTH_CHALLENGE = 0x02
MSG_AUTH_RESPONSE = 0x03
MSG_AUTH_OK = 0x04
MSG_QUERY = 0x10
MSG_PREPARE = 0x11
MSG_PREPARE_OK = 0x12
MSG_EXECUTE = 0x13
MSG_CLOSE_STMT = 0x14
MSG_RESULT_HEADER = 0x20
MSG_ROW_CHUNK = 0x21
MSG_RESULT_END = 0x22
MSG_ERROR = 0x30
MSG_PING = 0x40
MSG_PONG = 0x41
MSG_USE_DB = 0x42
MSG_DUMP_DB = 0x43
MSG_DUMP_CHUNK = 0x44


# ---------------------------------------------------------------------------
# Complete DB-API 2.0 Exception Hierarchy (100% identical to stdlib sqlite3)
# ---------------------------------------------------------------------------
Warning = _stdlib_sqlite3.Warning
Error = _stdlib_sqlite3.Error
InterfaceError = _stdlib_sqlite3.InterfaceError
DatabaseError = _stdlib_sqlite3.DatabaseError
DataError = _stdlib_sqlite3.DataError
OperationalError = _stdlib_sqlite3.OperationalError
IntegrityError = _stdlib_sqlite3.IntegrityError
InternalError = _stdlib_sqlite3.InternalError
ProgrammingError = _stdlib_sqlite3.ProgrammingError
NotSupportedError = _stdlib_sqlite3.NotSupportedError

# Backwards-compatible alias
RustSqlError = DatabaseError


def _make_error(cls: type, message: str, code: int = 0, sqlite_code: int = 0) -> Error:
    err = cls(message)
    err.code = code
    err.sqlite_code = sqlite_code
    try:
        err.sqlite_errorcode = sqlite_code
    except (AttributeError, TypeError):
        pass
    return err


def _map_remote_error(message: str, code: int, sqlite_code: int) -> Error:
    base = sqlite_code & 0xFF
    if base == 19:  # SQLITE_CONSTRAINT
        return _make_error(IntegrityError, message, code=code, sqlite_code=sqlite_code)
    if base in (20, 25):  # SQLITE_MISMATCH / SQLITE_RANGE
        return _make_error(DataError, message, code=code, sqlite_code=sqlite_code)
    if base in (5, 6, 8, 10, 14):  # BUSY / LOCKED / READONLY / IOERR / CANTOPEN
        return _make_error(OperationalError, message, code=code, sqlite_code=sqlite_code)
    if base == 21:  # SQLITE_MISUSE
        return _make_error(ProgrammingError, message, code=code, sqlite_code=sqlite_code)
    if code == 1007:  # Config
        return _make_error(ProgrammingError, message, code=code, sqlite_code=sqlite_code)
    if code == 1010:  # Internal
        return _make_error(InternalError, message, code=code, sqlite_code=sqlite_code)
    if code == 1003:  # Protocol
        return _make_error(DatabaseError, message, code=code, sqlite_code=sqlite_code)
    return _make_error(OperationalError, message, code=code, sqlite_code=sqlite_code)


# ---------------------------------------------------------------------------
# `sqlite3.Row`-compatible Row object (supports index, slice, case-insensitive name, keys())
# ---------------------------------------------------------------------------
class Row:
    __slots__ = ("_keys", "_lower_map", "_values")

    def __init__(self, cursor: Any, values: Tuple[Any, ...]) -> None:
        desc = cursor.description or []
        keys = tuple(col[0] for col in desc)
        self._keys = keys
        lower_map: Dict[str, int] = {}
        for i, k in enumerate(keys):
            lower_map.setdefault(k.lower(), i)
        self._lower_map = lower_map
        self._values = tuple(values)

    def keys(self) -> List[str]:
        return list(self._keys)

    def __getitem__(self, key: Union[int, slice, str]) -> Any:
        if isinstance(key, (int, slice)):
            return self._values[key]
        if isinstance(key, str):
            idx = self._lower_map.get(key.lower())
            if idx is None:
                raise IndexError(f"No item with that key: {key!r}")
            return self._values[idx]
        raise IndexError(f"Index must be int, slice, or str, not {type(key).__name__}")

    def __len__(self) -> int:
        return len(self._values)

    def __iter__(self) -> Iterator[Any]:
        return iter(self._values)

    def __eq__(self, other: object) -> bool:
        if isinstance(other, Row):
            return self._keys == other._keys and self._values == other._values
        return NotImplemented

    def __hash__(self) -> int:
        return hash((self._keys, self._values))

    def __repr__(self) -> str:
        return f"<rustsql.Row {dict(zip(self._keys, self._values))!r}>"


# ---------------------------------------------------------------------------
# Wire encoding helpers
# ---------------------------------------------------------------------------
def _pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def _pack_bytes(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _pack_value(v: Any) -> bytes:
    if v is None:
        return b"\x00"
    if isinstance(v, bool):
        return struct.pack(">Bq", 1, 1 if v else 0)
    if isinstance(v, int):
        if v < -(1 << 63) or v >= (1 << 63):
            raise OverflowError(f"Python int too large to convert to SQLite int64: {v}")
        return struct.pack(">Bq", 1, v)
    if isinstance(v, float):
        return struct.pack(">Bd", 2, v)
    if isinstance(v, str):
        return b"\x03" + _pack_str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return b"\x04" + _pack_bytes(bytes(v))
    if isinstance(v, datetime.datetime):
        return b"\x03" + _pack_str(v.isoformat(sep=" "))
    if isinstance(v, datetime.date):
        return b"\x03" + _pack_str(v.isoformat())
    raise InterfaceError(f"Unsupported parameter type: {type(v).__name__}")


def _pack_params(params: Optional[Union[Sequence[Any], Mapping[str, Any]]]) -> bytes:
    if not params:
        return b"\x00"
    if isinstance(params, Mapping):
        parts = [b"\x02", struct.pack(">I", len(params))]
        for k, v in params.items():
            parts.append(_pack_str(str(k)))
            parts.append(_pack_value(v))
        return b"".join(parts)
    parts = [b"\x01", struct.pack(">I", len(params))]
    for v in params:
        parts.append(_pack_value(v))
    return b"".join(parts)


def _unpack_str(buf: memoryview, pos: int) -> Tuple[str, int]:
    if pos + 4 > len(buf):
        raise DatabaseError("Truncated string length in wire frame")
    (n,) = struct.unpack_from(">I", buf, pos)
    pos += 4
    if n > len(buf) - pos:
        raise DatabaseError(f"Truncated string bytes in wire frame (need {n})")
    s = bytes(buf[pos : pos + n]).decode("utf-8")
    return s, pos + n


def _unpack_value(buf: memoryview, pos: int, text_factory: Any) -> Tuple[Any, int]:
    if pos >= len(buf):
        raise DatabaseError("Truncated value tag in wire frame")
    tag = buf[pos]
    pos += 1
    if tag == 0:
        return None, pos
    if tag == 1:
        if len(buf) - pos < 8:
            raise DatabaseError("Truncated int64 value in wire frame")
        (v,) = struct.unpack_from(">q", buf, pos)
        return v, pos + 8
    if tag == 2:
        if len(buf) - pos < 8:
            raise DatabaseError("Truncated float64 value in wire frame")
        (v,) = struct.unpack_from(">d", buf, pos)
        return v, pos + 8
    if tag == 3:
        if len(buf) - pos < 4:
            raise DatabaseError("Truncated text length in wire frame")
        (n,) = struct.unpack_from(">I", buf, pos)
        pos += 4
        if n > len(buf) - pos:
            raise DatabaseError(f"Truncated text bytes in wire frame (need {n})")
        raw = bytes(buf[pos : pos + n])
        if text_factory is str or text_factory is None:
            return raw.decode("utf-8"), pos + n
        if text_factory is bytes:
            return raw, pos + n
        return text_factory(raw), pos + n
    if tag == 4:
        if len(buf) - pos < 4:
            raise DatabaseError("Truncated blob length in wire frame")
        (n,) = struct.unpack_from(">I", buf, pos)
        pos += 4
        if n > len(buf) - pos:
            raise DatabaseError(f"Truncated blob bytes in wire frame (need {n})")
        return bytes(buf[pos : pos + n]), pos + n
    raise DatabaseError(f"Invalid value tag: {tag}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        data = sock.recv(n - len(chunks))
        if not data:
            raise OperationalError("Connection closed unexpectedly")
        chunks.extend(data)
    return bytes(chunks)


def _strip_leading_comments(sql: str) -> str:
    s = sql.lstrip()
    while True:
        if s.startswith("--"):
            nl = s.find("\n")
            s = "" if nl == -1 else s[nl + 1 :].lstrip()
        elif s.startswith("/*"):
            end = s.find("*/")
            s = "" if end == -1 else s[end + 2 :].lstrip()
        else:
            return s


def _leading_tokens(sql: str, max_tokens: int = 4) -> List[str]:
    n = len(sql)
    i = 0
    out: List[str] = []
    while i < n and len(out) < max_tokens:
        ch = sql[i]
        if ch.isspace():
            i += 1
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            out.append(sql[i:j].upper())
            i = j
        else:
            break
    return out


def _leading_keyword(sql: str) -> str:
    toks = _leading_tokens(sql, 1)
    return toks[0] if toks else ""


def _split_sql_statements(sql: str) -> List[str]:
    stmts: List[str] = []
    n = len(sql)
    i = 0
    start = 0
    in_sq = False
    in_dq = False
    in_bt = False
    in_br = False
    in_line = False
    in_block = False
    saw_create = False
    saw_trigger = False
    trigger_depth = 0
    case_depth = 0
    while i < n:
        ch = sql[i]
        if in_line:
            if ch == "\n":
                in_line = False
            i += 1
            continue
        if in_block:
            if ch == "*" and i + 1 < n and sql[i + 1] == "/":
                in_block = False
                i += 2
                continue
            i += 1
            continue
        if in_sq:
            if ch == "'":
                if i + 1 < n and sql[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == '"':
                if i + 1 < n and sql[i + 1] == '"':
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue
        if in_bt:
            if ch == "`":
                if i + 1 < n and sql[i + 1] == "`":
                    i += 2
                    continue
                in_bt = False
            i += 1
            continue
        if in_br:
            if ch == "]":
                in_br = False
            i += 1
            continue
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            in_line = True
            i += 2
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            in_block = True
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "`":
            in_bt = True
            i += 1
            continue
        if ch == "[":
            in_br = True
            i += 1
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            w = sql[i:j].upper()
            if trigger_depth == 0:
                if not saw_create and w == "CREATE":
                    saw_create = True
                elif saw_create and not saw_trigger and w == "TRIGGER":
                    saw_trigger = True
                elif saw_trigger and w == "BEGIN":
                    trigger_depth = 1
            elif w == "CASE":
                case_depth += 1
            elif w == "END":
                if case_depth > 0:
                    case_depth -= 1
                else:
                    trigger_depth = 0
                    saw_create = False
                    saw_trigger = False
            i = j
            continue
        if ch == ";" and trigger_depth == 0:
            part = _strip_leading_comments(sql[start:i]).strip()
            if part:
                stmts.append(part)
            start = i + 1
            saw_create = False
            saw_trigger = False
            case_depth = 0
        i += 1
    if start < n:
        part = _strip_leading_comments(sql[start:]).strip()
        if part:
            stmts.append(part)
    return stmts


def _is_dml_or_with_dml(sql: str) -> bool:
    kw = _leading_keyword(sql)
    if kw in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
        return True
    if kw == "WITH":
        # Check if a CTE wraps INSERT/UPDATE/DELETE/REPLACE outside comments, quotes, and brackets
        depth = 0
        i = 0
        n = len(sql)
        while i < n:
            ch = sql[i]
            if ch == "-" and i + 1 < n and sql[i + 1] == "-":
                nl = sql.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if ch == "/" and i + 1 < n and sql[i + 1] == "*":
                end = sql.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if ch in ("'", '"', "`"):
                q = ch
                i += 1
                while i < n:
                    if sql[i] == q:
                        if i + 1 < n and sql[i + 1] == q:
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                continue
            if ch == "[":
                end = sql.find("]", i + 1)
                i = n if end == -1 else end + 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and (ch.isalpha() or ch == "_"):
                j = i + 1
                while j < n and (sql[j].isalnum() or sql[j] == "_"):
                    j += 1
                tok = sql[i:j].upper()
                if tok in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
                    return True
                i = j
                continue
            i += 1
    return False


def _is_insert_or_replace(sql: str) -> bool:
    stmts = _split_sql_statements(sql)
    if not stmts:
        return False
    last = stmts[-1]
    kw = _leading_keyword(last)
    if kw in ("INSERT", "REPLACE"):
        return True
    if kw == "WITH":
        # Check top-level main statement keyword after CTE parens
        depth = 0
        i = 0
        n = len(last)
        while i < n:
            ch = last[i]
            if ch == "-" and i + 1 < n and last[i + 1] == "-":
                nl = last.find("\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if ch == "/" and i + 1 < n and last[i + 1] == "*":
                end = last.find("*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if ch in ("'", '"', "`"):
                q = ch
                i += 1
                while i < n:
                    if last[i] == q:
                        if i + 1 < n and last[i + 1] == q:
                            i += 2
                            continue
                        i += 1
                        break
                    i += 1
                continue
            if ch == "[":
                end = last.find("]", i + 1)
                i = n if end == -1 else end + 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif depth == 0 and (ch.isalpha() or ch == "_"):
                j = i + 1
                while j < n and (last[j].isalnum() or last[j] == "_"):
                    j += 1
                tok = last[i:j].upper()
                if tok in ("INSERT", "REPLACE"):
                    return True
                i = j
                continue
            i += 1
    return False


_RUSTSQL_META_DUMP_RE = re.compile(
    r'^\s*(?:CREATE\s+TABLE|INSERT\s+INTO)\s+"?_rustsql_meta"?(?:\s|\(|$)',
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Cursor (100% compatible with sqlite3.Cursor)
# ---------------------------------------------------------------------------
class Cursor:
    def __init__(self, conn: "Connection", local_cursor: Optional[_stdlib_sqlite3.Cursor] = None) -> None:
        self._conn = conn
        self._local_cur = local_cursor
        self.arraysize: int = 1
        self._row_factory: Any = _UNSET
        self.description: Optional[List[Tuple[str, Optional[str], None, None, None, None, None]]] = None
        self.rowcount: int = -1
        self.lastrowid: Optional[int] = None
        self.last_engine: str = "SQLITE"
        self.last_elapsed_us: int = 0
        self._rows: List[Tuple[Any, ...]] = []
        self._pos: int = 0
        self._closed: bool = False

    @property
    def row_factory(self) -> Optional[Callable[["Cursor", Tuple[Any, ...]], Any]]:
        return self._conn.row_factory if self._row_factory is _UNSET else self._row_factory

    @row_factory.setter
    def row_factory(self, val: Optional[Callable[["Cursor", Tuple[Any, ...]], Any]]) -> None:
        self._row_factory = val

    @property
    def connection(self) -> "Connection":
        return self._conn

    def _check_open(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot operate on a closed cursor.")
        self._conn._check_open()

    def _effective_row_factory(self) -> Optional[Callable[..., Any]]:
        if self._row_factory is not _UNSET:
            return self._row_factory
        return self._conn.row_factory

    def _apply_row_factory(self, raw_row: Tuple[Any, ...]) -> Any:
        rf = self._effective_row_factory()
        if rf is None:
            return raw_row
        if rf is _stdlib_sqlite3.Row or rf is Row:
            return Row(self, raw_row)
        return rf(self, raw_row)

    def execute(
        self,
        sql: str,
        parameters: Optional[Union[Sequence[Any], Mapping[str, Any]]] = None,
        *,
        engine: Optional[str] = None,
    ) -> "Cursor":
        self._check_open()
        if engine is not None:
            if not isinstance(engine, str) or engine.lower() not in ("auto", "olap", "sqlite"):
                raise ProgrammingError(f"Invalid engine hint: {engine!r}")
        if self._conn.is_remote and self._conn._trace_callback is not None:
            try:
                self._conn._trace_callback(sql)
            except Exception:
                pass

        if not self._conn.is_remote:
            assert self._local_cur is not None
            if parameters is None:
                self._local_cur.execute(sql)
            else:
                self._local_cur.execute(sql, parameters)
            self._sync_from_local_cursor()
            return self

        with self._conn._lock:
            self._conn._maybe_implicit_begin(sql)
            hint = self._conn._engine_hint
            if engine is not None:
                eng_l = engine.lower()
                if eng_l == "olap":
                    hint = 1
                elif eng_l == "sqlite":
                    hint = 2
                elif eng_l == "auto":
                    hint = 0

            payload = bytes([hint]) + _pack_str(sql) + _pack_params(parameters)
            self._conn._write_frame(MSG_QUERY, 0, payload)
            self._read_remote_result(sql)
            return self

    def executemany(self, sql: str, seq_of_parameters: Sequence[Any]) -> "Cursor":
        self._check_open()
        if self._conn.is_remote and self._conn._trace_callback is not None:
            try:
                self._conn._trace_callback(sql)
            except Exception:
                pass

        if not self._conn.is_remote:
            assert self._local_cur is not None
            self._local_cur.executemany(sql, seq_of_parameters)
            self._sync_from_local_cursor()
            return self

        with self._conn._lock:
            self.description = None
            self._rows = []
            self._pos = 0
            self.rowcount = 0
            self._conn._maybe_implicit_begin(sql)
            self._conn._write_frame(MSG_PREPARE, 0, _pack_str(sql))
            mt, _, resp = self._conn._read_frame()
            if mt == MSG_ERROR:
                self._conn._raise_error(resp)
            if mt != MSG_PREPARE_OK or len(resp) < 8:
                self._conn._mark_broken()
                raise DatabaseError(f"Unexpected prepare reply 0x{mt:02x}")
            stmt_id, _ = struct.unpack_from(">II", resp, 0)
            total_affected = 0
            is_dml = _is_dml_or_with_dml(sql)
            try:
                for p in seq_of_parameters:
                    payload = struct.pack(">IB", stmt_id, self._conn._engine_hint) + _pack_params(p)
                    self._conn._write_frame(MSG_EXECUTE, 0, payload)
                    self._read_remote_result(sql, forbid_rows=True)
                    if self.rowcount > 0:
                        total_affected += self.rowcount
            finally:
                if not self._conn._broken and self._conn._sock is not None:
                    try:
                        self._conn._write_frame(MSG_CLOSE_STMT, 0, struct.pack(">I", stmt_id))
                    except Exception:
                        pass
            self.rowcount = total_affected if is_dml else -1
            return self

    def executescript(self, sql_script: str) -> "Cursor":
        self._check_open()
        if self._conn.is_remote and self._conn._trace_callback is not None:
            try:
                self._conn._trace_callback(sql_script)
            except Exception:
                pass

        if not self._conn.is_remote:
            assert self._local_cur is not None
            self._local_cur.executescript(sql_script)
            self._sync_from_local_cursor()
            return self

        with self._conn._lock:
            # Per stdlib sqlite3 spec, executescript implicitly commits only under LEGACY_TRANSACTION_CONTROL
            if self._conn._autocommit == LEGACY_TRANSACTION_CONTROL and self._conn._in_transaction:
                self._conn.commit()
            payload = bytes([2]) + _pack_str(sql_script) + b"\x00"
            self._conn._write_frame(MSG_QUERY, 0, payload)
            self._read_remote_result(sql_script)
            return self

    def _sync_from_local_cursor(self) -> None:
        assert self._local_cur is not None
        self.description = list(self._local_cur.description) if self._local_cur.description else None
        self.rowcount = self._local_cur.rowcount
        self.lastrowid = self._local_cur.lastrowid
        self.last_engine = "SQLITE"
        self.last_elapsed_us = 0
        self._rows = []
        self._pos = 0

    def _read_remote_result(self, sql: str, *, forbid_rows: bool = False) -> None:
        self.description = None
        self._rows = []
        self._pos = 0
        seen_header = False
        tf = self._conn.text_factory
        while True:
            mt, _, payload = self._conn._read_frame()
            mv = memoryview(payload)
            server_err_raised = False
            try:
                if mt == MSG_RESULT_HEADER:
                    if len(mv) < 5:
                        raise DatabaseError("Truncated ResultHeader")
                    engine_byte, col_count = struct.unpack_from(">BI", mv, 0)
                    if col_count > (len(mv) - 5) // 8:
                        raise DatabaseError(f"Invalid ResultHeader col_count: {col_count}")
                    self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                    pos = 5
                    desc = []
                    for _ in range(col_count):
                        name, pos = _unpack_str(mv, pos)
                        decl, pos = _unpack_str(mv, pos)
                        desc.append((name, decl or None, None, None, None, None, None))
                    self.description = desc
                    seen_header = True
                elif mt == MSG_ROW_CHUNK:
                    if not seen_header or self.description is None:
                        raise DatabaseError("Received RowChunk before ResultHeader")
                    if len(mv) < 8:
                        raise DatabaseError("Truncated RowChunk")
                    row_count, col_count = struct.unpack_from(">II", mv, 0)
                    rem = len(mv) - 8
                    if row_count > 0 and (
                        col_count == 0
                        or col_count != len(self.description)
                        or row_count * col_count > rem
                    ):
                        raise DatabaseError(
                            f"Invalid RowChunk dims: {row_count}x{col_count} (expected cols={len(self.description)})"
                        )
                    if forbid_rows:
                        continue
                    pos = 8
                    for _ in range(row_count):
                        row = []
                        for _ in range(col_count):
                            val, pos = _unpack_value(mv, pos, tf)
                            row.append(val)
                        self._rows.append(tuple(row))
                elif mt == MSG_RESULT_END:
                    if len(mv) < 33:
                        raise DatabaseError("Truncated ResultEnd")
                    engine_byte, affected, last_id, total_rows, elapsed_us = struct.unpack_from(
                        ">BQqQQ", mv, 0
                    )
                    self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                    self.last_elapsed_us = elapsed_us
                    self._conn._update_tx_state_after_sql(sql)
                    if forbid_rows and seen_header:
                        self.description = None
                        self._rows = []
                        server_err_raised = True
                        raise ProgrammingError("executemany() can only execute DML statements")
                    if self.description is not None:
                        self.rowcount = -1
                    else:
                        if _is_dml_or_with_dml(sql):
                            self.rowcount = int(affected)
                            self._conn._total_changes += int(affected)
                        else:
                            self.rowcount = -1
                        if _is_insert_or_replace(sql):
                            self.lastrowid = last_id
                    return
                elif mt == MSG_ERROR:
                    server_err_raised = True
                    self._conn._raise_error(payload)
                else:
                    raise DatabaseError(f"Unexpected message type 0x{mt:02x}")
            except BaseException:
                if not server_err_raised:
                    self._conn._mark_broken()
                raise

    def fetchone(self) -> Any:
        self._check_open()
        if not self._conn.is_remote:
            assert self._local_cur is not None
            raw = self._local_cur.fetchone()
            return None if raw is None else self._apply_row_factory(tuple(raw))
        if self._pos >= len(self._rows):
            return None
        raw = self._rows[self._pos]
        self._pos += 1
        return self._apply_row_factory(raw)

    def fetchmany(self, size: Optional[int] = None) -> List[Any]:
        self._check_open()
        n = self.arraysize if size is None else size
        if n <= 0:
            return []
        if not self._conn.is_remote:
            assert self._local_cur is not None
            return [self._apply_row_factory(tuple(r)) for r in self._local_cur.fetchmany(n)]
        end = min(len(self._rows), self._pos + n)
        out = [self._apply_row_factory(r) for r in self._rows[self._pos : end]]
        self._pos = end
        return out

    def fetchall(self) -> List[Any]:
        self._check_open()
        if not self._conn.is_remote:
            assert self._local_cur is not None
            return [self._apply_row_factory(tuple(r)) for r in self._local_cur.fetchall()]
        out = [self._apply_row_factory(r) for r in self._rows[self._pos :]]
        self._pos = len(self._rows)
        return out

    def __iter__(self) -> "Cursor":
        return self

    def __next__(self) -> Any:
        row = self.fetchone()
        if row is None:
            raise StopIteration
        return row

    def setinputsizes(self, sizes: Sequence[Any]) -> None:
        pass

    def setoutputsize(self, size: int, column: Optional[int] = None) -> None:
        pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._rows.clear()
        if self._local_cur is not None:
            self._local_cur.close()

    def __enter__(self) -> "Cursor":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


# ---------------------------------------------------------------------------
# Connection (100% compatible with sqlite3.Connection)
# ---------------------------------------------------------------------------
class Connection:
    Warning = Warning
    Error = Error
    InterfaceError = InterfaceError
    DatabaseError = DatabaseError
    DataError = DataError
    OperationalError = OperationalError
    IntegrityError = IntegrityError
    InternalError = InternalError
    ProgrammingError = ProgrammingError
    NotSupportedError = NotSupportedError

    def __init__(
        self,
        database: Union[str, os.PathLike[str]],
        timeout: float = 5.0,
        detect_types: int = 0,
        isolation_level: Optional[str] = "",
        check_same_thread: bool = True,
        cached_statements: int = 128,
        uri: bool = False,
        *,
        autocommit: Union[bool, int] = LEGACY_TRANSACTION_CONTROL,
    ) -> None:
        db_str = os.fspath(database)
        validated_iso = _validate_isolation_level(isolation_level)
        self._dsn = db_str
        self._closed = False
        self._broken = False
        self._check_same_thread = check_same_thread
        self._thread_id = threading.get_ident()
        self._lock = threading.RLock()
        self.row_factory: Optional[Callable[..., Any]] = None
        self._text_factory: Any = str
        self._trace_callback: Optional[Callable[[str], Any]] = None
        self._isolation_level: Optional[str] = validated_iso
        self._autocommit: Union[bool, int] = autocommit
        self._in_transaction: bool = False
        self._explicit_tx: bool = False
        self._savepoint_depth: int = 0
        self._total_changes: int = 0
        self._local_conn: Optional[_stdlib_sqlite3.Connection] = None
        self._sock: Optional[socket.socket] = None
        self.session_id: int = 0
        self.database: str = ""
        self._engine_hint: int = 0

        if db_str.lower().startswith("rustsql://"):
            self.is_remote = True
            self._connect_remote(db_str, timeout)
            if autocommit is False:
                try:
                    self._begin_remote("BEGIN")
                except BaseException:
                    self._mark_broken()
                    raise
        else:
            self.is_remote = False
            kwargs: Dict[str, Any] = {
                "timeout": timeout,
                "detect_types": detect_types,
                "isolation_level": validated_iso,
                "check_same_thread": check_same_thread,
                "cached_statements": cached_statements,
                "uri": uri,
            }
            if autocommit != LEGACY_TRANSACTION_CONTROL:
                kwargs["autocommit"] = autocommit
            self._local_conn = _stdlib_sqlite3.connect(db_str, **kwargs)
            self.database = db_str

    def _connect_remote(self, dsn: str, default_timeout: float) -> None:
        u = urlparse(dsn)
        if u.scheme.lower() != "rustsql":
            raise ProgrammingError(f"Unsupported DSN scheme: {u.scheme!r}")
        if not u.hostname:
            raise ProgrammingError("Missing host in RustSQL DSN")
        host = u.hostname
        try:
            parsed_port = u.port
        except ValueError as exc:
            raise ProgrammingError("Invalid port in RustSQL DSN") from exc
        if parsed_port is None:
            port = 6330
        elif not (1 <= parsed_port <= 65535):
            raise ProgrammingError(f"Invalid port in RustSQL DSN: {parsed_port}")
        else:
            port = parsed_port
        username = unquote(u.username) if u.username else "root"
        password = unquote(u.password) if u.password is not None else ""
        raw_db = u.path.lstrip("/").split("/")[0]
        database = unquote(raw_db) if raw_db else "default"
        qs = parse_qs(u.query, keep_blank_values=True)
        if "timeout_ms" in qs:
            raw_ms = qs["timeout_ms"][0]
            if not raw_ms:
                raise ProgrammingError("timeout_ms cannot be empty")
            try:
                ms = int(raw_ms)
            except ValueError as exc:
                raise ProgrammingError(f"Invalid timeout_ms: {raw_ms!r}") from exc
            if ms <= 0:
                raise ProgrammingError(f"timeout_ms must be > 0, got {ms}")
            timeout_sec = ms / 1000.0
        else:
            if default_timeout <= 0:
                raise ProgrammingError(f"timeout must be > 0, got {default_timeout}")
            timeout_sec = default_timeout

        eng = qs.get("engine", ["auto"])[0].lower()
        if eng in ("", "auto"):
            self._engine_hint = 0
        elif eng == "olap":
            self._engine_hint = 1
        elif eng == "sqlite":
            self._engine_hint = 2
        else:
            raise ProgrammingError(f"Invalid engine hint: {eng!r}")

        tls_mode = qs.get("tls", ["off"])[0].lower()
        prefer_tls = False
        if tls_mode in ("", "off", "false", "0"):
            use_tls = False
            insecure = False
        elif tls_mode in ("require", "on", "true", "1"):
            use_tls = True
            insecure = False
        elif tls_mode == "prefer":
            use_tls = True
            prefer_tls = True
            insecure = False
        elif tls_mode == "insecure":
            use_tls = True
            insecure = True
        else:
            raise ProgrammingError(f"Invalid tls mode: {tls_mode!r}")

        ca_pem: Optional[str] = None
        if "ca_pem" in qs:
            ca_pem = qs["ca_pem"][0]
            if not ca_pem:
                raise ProgrammingError("ca_pem cannot be empty")

        sock = socket.create_connection((host, port), timeout=timeout_sec)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if use_tls:
                ctx = ssl.create_default_context(cafile=ca_pem) if ca_pem else ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                if insecure:
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                try:
                    sock = ctx.wrap_socket(sock, server_hostname=host)
                except (ssl.SSLError, OSError):
                    if not prefer_tls:
                        raise
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = socket.create_connection((host, port), timeout=timeout_sec)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sock = sock

            hello = (
                struct.pack(">H", PROTO_VERSION)
                + _pack_str(username)
                + _pack_str(database)
                + struct.pack(">I", 0)
            )
            self._write_frame(MSG_AUTH_HELLO, 0, hello)

            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_AUTH_CHALLENGE or len(payload) < 32:
                raise OperationalError(f"Expected AuthChallenge, got 0x{mt:02x}")
            nonce = payload[:32]

            key = hashlib.sha256(password.encode("utf-8")).digest()
            mac = hmac.new(key, nonce, hashlib.sha256).digest()
            self._write_frame(MSG_AUTH_RESPONSE, 0, mac)

            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_AUTH_OK or len(payload) < 8:
                raise OperationalError(f"Expected AuthOk, got 0x{mt:02x}")
            (self.session_id,) = struct.unpack_from(">Q", payload, 0)
            self.database, _ = _unpack_str(memoryview(payload), 8)
        except Exception:
            try:
                sock.close()
            except OSError:
                pass
            self._sock = None
            self._broken = True
            raise

    def _mark_broken(self) -> None:
        self._broken = True
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def _check_open(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot operate on a closed database.")
        if self.is_remote:
            if self._check_same_thread and threading.get_ident() != self._thread_id:
                raise ProgrammingError(
                    "SQLite objects created in a thread can only be used in that same thread."
                )
            if self._broken or self._sock is None:
                raise OperationalError("Remote connection is broken or closed.")

    @property
    def text_factory(self) -> Any:
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.text_factory
        return self._text_factory

    @text_factory.setter
    def text_factory(self, val: Any) -> None:
        self._text_factory = val
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.text_factory = val

    @property
    def isolation_level(self) -> Optional[str]:
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.isolation_level
        return self._isolation_level

    @isolation_level.setter
    def isolation_level(self, val: Optional[str]) -> None:
        validated = _validate_isolation_level(val)
        self._isolation_level = validated
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.isolation_level = validated

    @property
    def autocommit(self) -> Union[bool, int]:
        if not self.is_remote and self._local_conn is not None:
            return getattr(self._local_conn, "autocommit", LEGACY_TRANSACTION_CONTROL)
        return self._autocommit

    @autocommit.setter
    def autocommit(self, val: Union[bool, int]) -> None:
        self._check_open()
        if val not in (True, False, LEGACY_TRANSACTION_CONTROL):
            raise ValueError(
                "autocommit must be True, False, or LEGACY_TRANSACTION_CONTROL"
            )
        if not self.is_remote and self._local_conn is not None and hasattr(self._local_conn, "autocommit"):
            self._local_conn.autocommit = val
            self._autocommit = val
        elif self.is_remote:
            with self._lock:
                if val is True and self._in_transaction:
                    # Commit before updating self._autocommit so failure preserves consistent state
                    self._commit_remote_raw()
                elif val is False and not self._in_transaction:
                    self._begin_remote("BEGIN")
                self._autocommit = val
        else:
            self._autocommit = val

    @property
    def in_transaction(self) -> bool:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.in_transaction
        return self._in_transaction

    @property
    def total_changes(self) -> int:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.total_changes
        return self._total_changes

    def _maybe_implicit_begin(self, sql: str) -> None:
        if self._in_transaction:
            return
        if self._autocommit is True:
            return
        if self._autocommit == LEGACY_TRANSACTION_CONTROL and self._isolation_level is None:
            return
        if _is_dml_or_with_dml(sql):
            begin_stmt = "BEGIN" if not self._isolation_level else f"BEGIN {self._isolation_level}"
            self._begin_remote(begin_stmt)

    def _begin_remote(self, begin_sql: str) -> None:
        payload = bytes([2]) + _pack_str(begin_sql) + b"\x00"
        self._write_frame(MSG_QUERY, 0, payload)
        mt, _, resp = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(resp)
        if mt != MSG_RESULT_END:
            self._mark_broken()
            raise OperationalError(f"Unexpected BEGIN reply 0x{mt:02x}")
        self._in_transaction = True
        self._explicit_tx = True

    def _commit_remote_raw(self) -> None:
        payload = bytes([2]) + _pack_str("COMMIT") + b"\x00"
        self._write_frame(MSG_QUERY, 0, payload)
        mt, _, resp = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(resp)
        if mt != MSG_RESULT_END:
            self._mark_broken()
            raise OperationalError(f"Unexpected COMMIT reply 0x{mt:02x}")
        self._in_transaction = False
        self._explicit_tx = False
        self._savepoint_depth = 0

    def _update_tx_state_after_sql(self, sql: str) -> None:
        for stmt in _split_sql_statements(sql):
            toks = _leading_tokens(stmt, 3)
            if not toks:
                continue
            kw = toks[0]
            if kw == "BEGIN":
                self._in_transaction = True
                self._explicit_tx = True
            elif kw == "SAVEPOINT":
                self._in_transaction = True
                self._savepoint_depth += 1
            elif kw == "RELEASE":
                if self._savepoint_depth > 0:
                    self._savepoint_depth -= 1
                if not self._explicit_tx and self._savepoint_depth == 0:
                    self._in_transaction = False
            elif kw in ("COMMIT", "END"):
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoint_depth = 0
            elif kw == "ROLLBACK":
                # `ROLLBACK [TRANSACTION] TO [SAVEPOINT] <name>` does NOT end outer transaction
                if len(toks) >= 2 and toks[1] == "TO":
                    continue
                if len(toks) >= 3 and toks[1] == "TRANSACTION" and toks[2] == "TO":
                    continue
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoint_depth = 0

    def cursor(self, factory: Optional[Callable[..., Any]] = None) -> Cursor:
        self._check_open()
        if factory is not None:
            return factory(self)
        if not self.is_remote:
            assert self._local_conn is not None
            return Cursor(self, self._local_conn.cursor())
        return Cursor(self)

    def execute(
        self,
        sql: str,
        parameters: Optional[Union[Sequence[Any], Dict[str, Any]]] = None,
        *,
        engine: Optional[str] = None,
    ) -> Cursor:
        return self.cursor().execute(sql, parameters, engine=engine)

    def executemany(self, sql: str, seq_of_parameters: Sequence[Any]) -> Cursor:
        return self.cursor().executemany(sql, seq_of_parameters)

    def executescript(self, sql_script: str) -> Cursor:
        return self.cursor().executescript(sql_script)

    def commit(self) -> None:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            self._local_conn.commit()
            return
        with self._lock:
            if self._in_transaction:
                self._commit_remote_raw()
                if self._autocommit is False:
                    self._begin_remote("BEGIN")

    def rollback(self) -> None:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            self._local_conn.rollback()
            return
        with self._lock:
            if self._in_transaction:
                payload = bytes([2]) + _pack_str("ROLLBACK") + b"\x00"
                self._write_frame(MSG_QUERY, 0, payload)
                mt, _, resp = self._read_frame()
                if mt == MSG_ERROR:
                    self._raise_error(resp)
                if mt != MSG_RESULT_END:
                    self._mark_broken()
                    raise OperationalError(f"Unexpected ROLLBACK reply 0x{mt:02x}")
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoint_depth = 0
                if self._autocommit is False:
                    self._begin_remote("BEGIN")

    def ping(self) -> None:
        self._check_open()
        if not self.is_remote:
            self.execute("SELECT 1")
            return
        with self._lock:
            self._write_frame(MSG_PING, 0, b"")
            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_PONG:
                self._mark_broken()
                raise OperationalError(f"Unexpected ping reply 0x{mt:02x}")

    def use_database(self, database: str) -> None:
        self._check_open()
        if not self.is_remote:
            raise NotSupportedError("use_database() is only supported for remote rustsql:// connections")
        with self._lock:
            self._write_frame(MSG_USE_DB, 0, _pack_str(database))
            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_AUTH_OK or len(payload) < 8:
                self._mark_broken()
                raise OperationalError(f"Unexpected UseDb reply 0x{mt:02x}")
            try:
                self.database, _ = _unpack_str(memoryview(payload), 8)
            except BaseException:
                self._mark_broken()
                raise

    def serialize(self, *, name: str = "main") -> bytes:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            return self._local_conn.serialize(name=name)
        if name != "main":
            raise OperationalError(f"unknown database {name}")
        with self._lock:
            self._write_frame(MSG_DUMP_DB, 0, b"")
            chunks = bytearray()
            while True:
                mt, flags, payload = self._read_frame()
                if mt == MSG_ERROR:
                    self._raise_error(payload)
                if mt != MSG_DUMP_CHUNK:
                    self._mark_broken()
                    raise OperationalError(f"Unexpected dump message 0x{mt:02x}")
                chunks.extend(payload)
                if (flags & FLAG_MORE) == 0:
                    break
            return bytes(chunks)

    def backup(
        self,
        target: Union[_stdlib_sqlite3.Connection, "Connection", str, os.PathLike[str]],
        *,
        pages: int = -1,
        progress: Optional[Callable[[int, int, int], Any]] = None,
        name: str = "main",
        sleep: float = 0.25,
    ) -> None:
        self._check_open()
        if isinstance(target, (str, os.PathLike)):
            if self.is_remote:
                if name != "main":
                    raise OperationalError(f"unknown database {name}")
                target_path = os.fspath(target)
                dest_dir = os.path.dirname(os.path.abspath(target_path)) or "."
                fd, tmp_path = tempfile.mkstemp(prefix=".rustsql-backup-", suffix=".tmp", dir=dest_dir)
                total_bytes = 0
                stream_active = False
                try:
                    with os.fdopen(fd, "wb") as f:
                        with self._lock:
                            self._write_frame(MSG_DUMP_DB, 0, b"")
                            stream_active = True
                            while True:
                                mt, flags, payload = self._read_frame()
                                if mt == MSG_ERROR:
                                    stream_active = False
                                    self._raise_error(payload)
                                if mt != MSG_DUMP_CHUNK:
                                    self._mark_broken()
                                    raise OperationalError(f"Unexpected dump message 0x{mt:02x}")
                                if (flags & FLAG_MORE) == 0:
                                    stream_active = False
                                if payload:
                                    f.write(payload)
                                    total_bytes += len(payload)
                                if not stream_active:
                                    break
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp_path, target_path)
                except BaseException:
                    if stream_active:
                        self._mark_broken()
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
                    raise
                if progress is not None:
                    total = max(1, (total_bytes + 4095) // 4096)
                    progress(101, 0, total)
                return
            dst = _stdlib_sqlite3.connect(os.fspath(target))
            try:
                assert self._local_conn is not None
                self._local_conn.backup(dst, pages=pages, progress=progress, name=name, sleep=sleep)
            finally:
                dst.close()
            return

        raw_target = target._local_conn if isinstance(target, Connection) else target
        if raw_target is None:
            raise NotSupportedError("backup() target must be a local sqlite3/rustsql connection or file path")

        if not self.is_remote:
            assert self._local_conn is not None
            self._local_conn.backup(raw_target, pages=pages, progress=progress, name=name, sleep=sleep)
            return

        data = self.serialize(name=name)
        mem = _stdlib_sqlite3.connect(":memory:")
        try:
            mem.deserialize(data)
            mem.backup(raw_target, pages=pages, progress=progress, name="main", sleep=sleep)
        finally:
            mem.close()

    def iterdump(self) -> Iterator[str]:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            yield from self._local_conn.iterdump()
            return
        data = self.serialize()
        mem = _stdlib_sqlite3.connect(":memory:")
        try:
            mem.deserialize(data)
            for line in mem.iterdump():
                if _RUSTSQL_META_DUMP_RE.match(line):
                    continue
                yield line
        finally:
            mem.close()

    def set_trace_callback(self, trace_callback: Optional[Callable[[str], Any]]) -> None:
        self._check_open()
        self._trace_callback = trace_callback
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.set_trace_callback(trace_callback)

    def getlimit(self, category: int) -> int:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.getlimit(category)
        mem = _stdlib_sqlite3.connect(":memory:")
        try:
            return mem.getlimit(category)
        finally:
            mem.close()

    def setlimit(self, category: int, limit: int) -> int:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.setlimit(category, limit)
        raise NotSupportedError("setlimit() is only supported for local SQLite connections")

    def getconfig(self, op: int) -> bool:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.getconfig(op)
        return False

    def setconfig(self, op: int, enable: bool = True) -> bool:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.setconfig(op, enable)
        raise NotSupportedError("setconfig() is only supported for local SQLite connections")

    def deserialize(self, data: bytes, *, name: str = "main") -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.deserialize(data, name=name)
            return
        raise NotSupportedError("deserialize() is only supported for local SQLite connections")

    def create_function(self, name: str, narg: int, func: Optional[Callable[..., Any]], *, deterministic: bool = False) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.create_function(name, narg, func, deterministic=deterministic)
            return
        raise NotSupportedError(f"create_function({name!r}) requires in-process local SQLite")

    def create_aggregate(self, name: str, n_arg: int, aggregate_class: Any) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.create_aggregate(name, n_arg, aggregate_class)
            return
        raise NotSupportedError(f"create_aggregate({name!r}) requires in-process local SQLite")

    def create_window_function(self, name: str, num_params: int, aggregate_class: Any) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.create_window_function(name, num_params, aggregate_class)
            return
        raise NotSupportedError(f"create_window_function({name!r}) requires in-process local SQLite")

    def create_collation(self, name: str, callable: Optional[Callable[[str, str], int]]) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.create_collation(name, callable)
            return
        raise NotSupportedError(f"create_collation({name!r}) requires in-process local SQLite")

    def set_authorizer(self, authorizer_callback: Optional[Callable[..., int]]) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.set_authorizer(authorizer_callback)
            return
        raise NotSupportedError("set_authorizer() requires in-process local SQLite; use rustsql.toml RBAC remotely")

    def set_progress_handler(self, progress_handler: Optional[Callable[[], Any]], n: int) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.set_progress_handler(progress_handler, n)
            return
        raise NotSupportedError("set_progress_handler() requires in-process local SQLite")

    def enable_load_extension(self, enabled: bool) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.enable_load_extension(enabled)
            return
        if enabled:
            raise NotSupportedError("enable_load_extension(True) is disabled on remote rustsql://")

    def load_extension(self, path: str, *, entrypoint: Optional[str] = None) -> None:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            if entrypoint is not None:
                self._local_conn.load_extension(path, entrypoint=entrypoint)
            else:
                self._local_conn.load_extension(path)
            return
        raise NotSupportedError(f"load_extension({path!r}) is only supported for local SQLite")

    def blobopen(self, table: str, column: str, row: int, *, readonly: bool = False, name: str = "main") -> Any:
        self._check_open()
        if not self.is_remote and self._local_conn is not None:
            return self._local_conn.blobopen(table, column, row, readonly=readonly, name=name)
        raise NotSupportedError("blobopen() incremental C blob I/O requires local SQLite")

    def interrupt(self) -> None:
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.interrupt()

    def close(self) -> None:
        if self.is_remote and self._check_same_thread and threading.get_ident() != self._thread_id:
            raise ProgrammingError(
                "SQLite objects created in a thread can only be used in that same thread."
            )
        with self._lock:
            if self._closed:
                return
            self._closed = True
            if self._local_conn is not None:
                self._local_conn.close()
                self._local_conn = None
            sock = self._sock
            self._sock = None
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            if not self._closed and not self._broken:
                self.rollback()

    def _write_frame(self, msg_type: int, flags: int, payload: bytes) -> None:
        if len(payload) > MAX_PAYLOAD_LEN:
            raise InterfaceError(f"Outbound payload exceeds 64 MiB limit: {len(payload)}")
        sock = self._sock
        if sock is None or self._broken:
            raise OperationalError("Remote connection is broken or closed.")
        hdr = FRAME_MAGIC + struct.pack(">BBI", msg_type, flags, len(payload))
        try:
            sock.sendall(hdr + payload)
        except OSError as exc:
            self._mark_broken()
            raise OperationalError(f"Socket write failed: {exc}") from exc

    def _read_frame(self) -> Tuple[int, int, bytes]:
        sock = self._sock
        if sock is None or self._broken:
            raise OperationalError("Remote connection is broken or closed.")
        try:
            hdr = _recv_exact(sock, 8)
            if hdr[:2] != FRAME_MAGIC:
                raise OperationalError(f"Invalid frame magic: {hdr[:2]!r}")
            msg_type, flags, length = struct.unpack(">BBI", hdr[2:8])
            if flags & (FLAG_COMPRESSED | FLAG_ARROW_IPC):
                raise OperationalError(f"Unsupported frame flags: 0x{flags:02x}")
            if length > MAX_PAYLOAD_LEN:
                raise OperationalError(f"Frame payload too large: {length}")
            payload = _recv_exact(sock, length) if length > 0 else b""
            return msg_type, flags, payload
        except (OSError, OperationalError) as exc:
            self._mark_broken()
            if isinstance(exc, OperationalError):
                raise
            raise OperationalError(f"Socket read failed: {exc}") from exc

    def _raise_error(self, payload: bytes) -> None:
        if len(payload) < 8:
            self._mark_broken()
            raise DatabaseError("Truncated error payload")
        code, sqlite_code = struct.unpack_from(">Ii", payload, 0)
        try:
            msg, _ = _unpack_str(memoryview(payload), 8)
        except BaseException:
            self._mark_broken()
            raise
        raise _map_remote_error(msg, code=code, sqlite_code=sqlite_code)


def connect(
    database: Union[str, os.PathLike[str]],
    timeout: float = 5.0,
    detect_types: int = 0,
    isolation_level: Optional[str] = "",
    check_same_thread: bool = True,
    factory: Optional[type] = None,
    cached_statements: int = 128,
    uri: bool = False,
    *,
    autocommit: Union[bool, int] = LEGACY_TRANSACTION_CONTROL,
) -> Connection:
    cls = factory if factory is not None else Connection
    return cls(
        database,
        timeout=timeout,
        detect_types=detect_types,
        isolation_level=isolation_level,
        check_same_thread=check_same_thread,
        cached_statements=cached_statements,
        uri=uri,
        autocommit=autocommit,
    )
