"""Exhaustive Python `sqlite3` / DB-API 2.0 drop-in driver for RustSQL (`rustsql://`).

- Local paths / `:memory:` -> transparently delegates to Python's built-in `sqlite3`.
- `rustsql://user:pass@host:6330/db` -> connects remotely to a RustSQL server over TCP.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import socket
import sqlite3 as _stdlib_sqlite3
import ssl
import struct
import tempfile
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
FLAG_MORE = 0x04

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
        self._lower_map = {k.lower(): i for i, k in enumerate(keys)}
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
        if isinstance(other, tuple):
            return self._values == other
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
        return struct.pack(">Bq", 1, v)
    if isinstance(v, float):
        return struct.pack(">Bd", 2, v)
    if isinstance(v, str):
        return b"\x03" + _pack_str(v)
    if isinstance(v, (bytes, bytearray, memoryview)):
        return b"\x04" + _pack_bytes(bytes(v))
    raise InterfaceError(f"Unsupported parameter type: {type(v).__name__}")


def _pack_params(params: Optional[Union[Sequence[Any], Dict[str, Any]]]) -> bytes:
    if not params:
        return b"\x00"
    if isinstance(params, dict):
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
    (n,) = struct.unpack_from(">I", buf, pos)
    pos += 4
    s = bytes(buf[pos : pos + n]).decode("utf-8")
    return s, pos + n


def _unpack_value(buf: memoryview, pos: int, text_factory: Any) -> Tuple[Any, int]:
    tag = buf[pos]
    pos += 1
    if tag == 0:
        return None, pos
    if tag == 1:
        (v,) = struct.unpack_from(">q", buf, pos)
        return v, pos + 8
    if tag == 2:
        (v,) = struct.unpack_from(">d", buf, pos)
        return v, pos + 8
    if tag == 3:
        (n,) = struct.unpack_from(">I", buf, pos)
        pos += 4
        raw = bytes(buf[pos : pos + n])
        if text_factory is str or text_factory is None:
            return raw.decode("utf-8"), pos + n
        if text_factory is bytes:
            return raw, pos + n
        return text_factory(raw), pos + n
    if tag == 4:
        (n,) = struct.unpack_from(">I", buf, pos)
        pos += 4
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


def _leading_keyword(sql: str) -> str:
    s = sql.lstrip()
    while True:
        if s.startswith("--"):
            nl = s.find("\n")
            s = "" if nl == -1 else s[nl + 1 :].lstrip()
        elif s.startswith("/*"):
            end = s.find("*/")
            s = "" if end == -1 else s[end + 2 :].lstrip()
        else:
            break
    out = []
    for ch in s:
        if ch.isalpha() or ch == "_":
            out.append(ch.upper())
        else:
            break
    return "".join(out)


# ---------------------------------------------------------------------------
# Cursor (100% compatible with sqlite3.Cursor)
# ---------------------------------------------------------------------------
class Cursor:
    def __init__(self, conn: "Connection", local_cursor: Optional[_stdlib_sqlite3.Cursor] = None) -> None:
        self._conn = conn
        self._local_cur = local_cursor
        self.arraysize: int = 1
        self.row_factory: Optional[Callable[["Cursor", Tuple[Any, ...]], Any]] = conn.row_factory
        self.description: Optional[List[Tuple[str, Optional[str], None, None, None, None, None]]] = None
        self.rowcount: int = -1
        self.lastrowid: Optional[int] = None
        self.last_engine: str = "SQLITE"
        self.last_elapsed_us: int = 0
        self._rows: List[Tuple[Any, ...]] = []
        self._pos: int = 0
        self._closed: bool = False

    @property
    def connection(self) -> "Connection":
        return self._conn

    def _check_open(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot operate on a closed cursor.")
        self._conn._check_open()

    def _effective_row_factory(self) -> Optional[Callable[..., Any]]:
        return self.row_factory if self.row_factory is not None else self._conn.row_factory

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
        parameters: Optional[Union[Sequence[Any], Dict[str, Any]]] = None,
        *,
        engine: Optional[str] = None,
    ) -> "Cursor":
        self._check_open()
        if self._conn._trace_callback is not None:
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

        self._conn._maybe_implicit_begin(sql)
        hint = self._conn._engine_hint
        if engine == "olap":
            hint = 1
        elif engine == "sqlite":
            hint = 2
        elif engine == "auto":
            hint = 0

        payload = bytes([hint]) + _pack_str(sql) + _pack_params(parameters)
        self._conn._write_frame(MSG_QUERY, 0, payload)
        self._read_remote_result(sql)
        return self

    def executemany(self, sql: str, seq_of_parameters: Sequence[Any]) -> "Cursor":
        self._check_open()
        if self._conn._trace_callback is not None:
            try:
                self._conn._trace_callback(sql)
            except Exception:
                pass

        if not self._conn.is_remote:
            assert self._local_cur is not None
            self._local_cur.executemany(sql, seq_of_parameters)
            self._sync_from_local_cursor()
            return self

        self._conn._maybe_implicit_begin(sql)
        self._conn._write_frame(MSG_PREPARE, 0, _pack_str(sql))
        mt, _, resp = self._conn._read_frame()
        if mt == MSG_ERROR:
            self._conn._raise_error(resp)
        stmt_id, _ = struct.unpack_from(">II", resp, 0)
        total_affected = 0
        try:
            for p in seq_of_parameters:
                payload = struct.pack(">IB", stmt_id, self._conn._engine_hint) + _pack_params(p)
                self._conn._write_frame(MSG_EXECUTE, 0, payload)
                self._read_remote_result(sql)
                if self.rowcount > 0:
                    total_affected += self.rowcount
        finally:
            self._conn._write_frame(MSG_CLOSE_STMT, 0, struct.pack(">I", stmt_id))
        self.rowcount = total_affected
        return self

    def executescript(self, sql_script: str) -> "Cursor":
        self._check_open()
        if self._conn._trace_callback is not None:
            try:
                self._conn._trace_callback(sql_script)
            except Exception:
                pass

        if not self._conn.is_remote:
            assert self._local_cur is not None
            self._local_cur.executescript(sql_script)
            self._sync_from_local_cursor()
            return self

        # Per sqlite3 spec, executescript commits any open implicit transaction first
        if self._conn._in_transaction:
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

    def _read_remote_result(self, sql: str) -> None:
        self.description = None
        self._rows = []
        self._pos = 0
        tf = self._conn.text_factory
        while True:
            mt, _, payload = self._conn._read_frame()
            mv = memoryview(payload)
            if mt == MSG_RESULT_HEADER:
                engine_byte, col_count = struct.unpack_from(">BI", mv, 0)
                self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                pos = 5
                desc = []
                for _ in range(col_count):
                    name, pos = _unpack_str(mv, pos)
                    decl, pos = _unpack_str(mv, pos)
                    desc.append((name, decl or None, None, None, None, None, None))
                self.description = desc
            elif mt == MSG_ROW_CHUNK:
                row_count, col_count = struct.unpack_from(">II", mv, 0)
                pos = 8
                for _ in range(row_count):
                    row = []
                    for _ in range(col_count):
                        val, pos = _unpack_value(mv, pos, tf)
                        row.append(val)
                    self._rows.append(tuple(row))
            elif mt == MSG_RESULT_END:
                engine_byte, affected, last_id, total_rows, elapsed_us = struct.unpack_from(
                    ">BQqQQ", mv, 0
                )
                self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                self.lastrowid = last_id if self.description is None else self.lastrowid
                self.last_elapsed_us = elapsed_us
                if self.description is not None:
                    self.rowcount = -1
                else:
                    self.rowcount = int(affected)
                    self._conn._total_changes += int(affected)
                self._conn._update_tx_state_after_sql(sql)
                return
            elif mt == MSG_ERROR:
                self._conn._raise_error(payload)
            else:
                raise DatabaseError(f"Unexpected message type 0x{mt:02x}")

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
        self._dsn = db_str
        self._closed = False
        self.row_factory: Optional[Callable[..., Any]] = None
        self._text_factory: Any = str
        self._trace_callback: Optional[Callable[[str], Any]] = None
        self._isolation_level: Optional[str] = isolation_level
        self._autocommit: Union[bool, int] = autocommit
        self._in_transaction: bool = False
        self._total_changes: int = 0
        self._local_conn: Optional[_stdlib_sqlite3.Connection] = None
        self._sock: Optional[socket.socket] = None
        self.session_id: int = 0
        self.database: str = ""
        self._engine_hint: int = 0

        if db_str.startswith("rustsql://"):
            self.is_remote = True
            self._connect_remote(db_str, timeout)
            if autocommit is False:
                self._begin_remote("BEGIN")
        else:
            self.is_remote = False
            kwargs: Dict[str, Any] = {
                "timeout": timeout,
                "detect_types": detect_types,
                "isolation_level": isolation_level,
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
        if u.scheme != "rustsql":
            raise ProgrammingError(f"Unsupported DSN scheme: {u.scheme!r}")
        host = u.hostname or "127.0.0.1"
        port = u.port or 6330
        username = unquote(u.username) if u.username else "root"
        password = unquote(u.password) if u.password else ""
        database = u.path.lstrip("/").split("/")[0] or "default"
        qs = parse_qs(u.query)
        timeout_sec = (
            int(qs["timeout_ms"][0]) / 1000.0 if "timeout_ms" in qs else default_timeout
        )
        eng = qs.get("engine", ["auto"])[0].lower()
        self._engine_hint = 1 if eng == "olap" else (2 if eng == "sqlite" else 0)

        self._sock = socket.create_connection((host, port), timeout=timeout_sec)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        tls_mode = qs.get("tls", ["off"])[0].lower()
        if tls_mode in ("require", "on", "true", "insecure"):
            ctx = ssl.create_default_context()
            if tls_mode == "insecure":
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            self._sock = ctx.wrap_socket(self._sock, server_hostname=host)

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
        if mt != MSG_AUTH_CHALLENGE:
            raise OperationalError(f"Expected AuthChallenge, got 0x{mt:02x}")
        nonce = payload[:32]

        key = hashlib.sha256(password.encode("utf-8")).digest()
        mac = hmac.new(key, nonce, hashlib.sha256).digest()
        self._write_frame(MSG_AUTH_RESPONSE, 0, mac)

        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        if mt != MSG_AUTH_OK:
            raise OperationalError(f"Expected AuthOk, got 0x{mt:02x}")
        (self.session_id,) = struct.unpack_from(">Q", payload, 0)
        self.database, _ = _unpack_str(memoryview(payload), 8)

    def _check_open(self) -> None:
        if self._closed:
            raise ProgrammingError("Cannot operate on a closed database.")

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
        self._isolation_level = val
        if not self.is_remote and self._local_conn is not None:
            self._local_conn.isolation_level = val

    @property
    def autocommit(self) -> Union[bool, int]:
        if not self.is_remote and self._local_conn is not None:
            return getattr(self._local_conn, "autocommit", LEGACY_TRANSACTION_CONTROL)
        return self._autocommit

    @autocommit.setter
    def autocommit(self, val: Union[bool, int]) -> None:
        self._autocommit = val
        if not self.is_remote and self._local_conn is not None and hasattr(self._local_conn, "autocommit"):
            self._local_conn.autocommit = val
        elif self.is_remote and val is True and self._in_transaction:
            self.commit()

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
        kw = _leading_keyword(sql)
        if kw in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
            begin_stmt = "BEGIN" if not self._isolation_level else f"BEGIN {self._isolation_level}"
            self._begin_remote(begin_stmt)

    def _begin_remote(self, begin_sql: str) -> None:
        payload = bytes([2]) + _pack_str(begin_sql) + b"\x00"
        self._write_frame(MSG_QUERY, 0, payload)
        mt, _, resp = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(resp)
        self._in_transaction = True

    def _update_tx_state_after_sql(self, sql: str) -> None:
        kw = _leading_keyword(sql)
        if kw == "BEGIN":
            self._in_transaction = True
        elif kw in ("COMMIT", "END", "ROLLBACK") and " TO " not in sql.upper():
            self._in_transaction = False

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
        if self._in_transaction:
            payload = bytes([2]) + _pack_str("COMMIT") + b"\x00"
            self._write_frame(MSG_QUERY, 0, payload)
            mt, _, resp = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(resp)
            self._in_transaction = False
            if self._autocommit is False:
                self._begin_remote("BEGIN")

    def rollback(self) -> None:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            self._local_conn.rollback()
            return
        if self._in_transaction:
            payload = bytes([2]) + _pack_str("ROLLBACK") + b"\x00"
            self._write_frame(MSG_QUERY, 0, payload)
            mt, _, resp = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(resp)
            self._in_transaction = False
            if self._autocommit is False:
                self._begin_remote("BEGIN")

    def ping(self) -> None:
        self._check_open()
        if not self.is_remote:
            self.execute("SELECT 1")
            return
        self._write_frame(MSG_PING, 0, b"")
        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        if mt != MSG_PONG:
            raise OperationalError(f"Unexpected ping reply 0x{mt:02x}")

    def use_database(self, database: str) -> None:
        self._check_open()
        if not self.is_remote:
            raise NotSupportedError("use_database() is only supported for remote rustsql:// connections")
        self._write_frame(MSG_USE_DB, 0, _pack_str(database))
        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        self.database, _ = _unpack_str(memoryview(payload), 8)

    def serialize(self, *, name: str = "main") -> bytes:
        self._check_open()
        if not self.is_remote:
            assert self._local_conn is not None
            return self._local_conn.serialize(name=name)
        self._write_frame(MSG_DUMP_DB, 0, b"")
        chunks = bytearray()
        while True:
            mt, flags, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_DUMP_CHUNK:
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
                raw = self.serialize(name=name)
                with open(target, "wb") as f:
                    f.write(raw)
                if progress is not None:
                    total = max(1, (len(raw) + 4095) // 4096)
                    progress(0, 0, total)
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
                if "_rustsql_meta" not in line:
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
        if self._closed:
            return
        self._closed = True
        if self._local_conn is not None:
            self._local_conn.close()
            self._local_conn = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        if exc_type is None:
            self.commit()
        else:
            self.rollback()

    def _write_frame(self, msg_type: int, flags: int, payload: bytes) -> None:
        assert self._sock is not None
        hdr = FRAME_MAGIC + struct.pack(">BBI", msg_type, flags, len(payload))
        self._sock.sendall(hdr + payload)

    def _read_frame(self) -> Tuple[int, int, bytes]:
        assert self._sock is not None
        hdr = _recv_exact(self._sock, 8)
        if hdr[:2] != FRAME_MAGIC:
            raise OperationalError(f"Invalid frame magic: {hdr[:2]!r}")
        msg_type, flags, length = struct.unpack(">BBI", hdr[2:8])
        if length > MAX_PAYLOAD_LEN:
            raise OperationalError(f"Frame payload too large: {length}")
        payload = _recv_exact(self._sock, length) if length > 0 else b""
        return msg_type, flags, payload

    def _raise_error(self, payload: bytes) -> None:
        code, sqlite_code = struct.unpack_from(">Ii", payload, 0)
        msg, _ = _unpack_str(memoryview(payload), 8)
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
