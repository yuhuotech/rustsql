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
import threading
from typing import Any, Callable, Dict, Iterator, Optional, Sequence, Tuple, Union

from .cursor import Cursor
from .errors import (
    LEGACY_TRANSACTION_CONTROL,
    PARSE_COLNAMES,
    PARSE_DECLTYPES,
    SQLITE_CONSTANTS,
    Binary,
    DatabaseError,
    DataError,
    Date,
    DateFromTicks,
    Error,
    IntegrityError,
    InterfaceError,
    InternalError,
    NotSupportedError,
    OperationalError,
    ProgrammingError,
    Row,
    RustSqlError,
    Time,
    TimeFromTicks,
    Timestamp,
    TimestampFromTicks,
    Warning,
    _map_remote_error,
    _validate_autocommit,
    _validate_isolation_level,
    apilevel,
    complete_statement,
    paramstyle,
    register_adapter,
    register_converter,
    sqlite_version,
    sqlite_version_info,
    threadsafety,
)
from .sql_lexer import (
    _RUSTSQL_META_DUMP_RE,
    _is_dml_or_with_dml,
    _leading_tokens,
    _lex_head_tokens,
    _split_sql_statements,
)
from .wire import (
    FLAG_ARROW_IPC,
    FLAG_COMPRESSED,
    FLAG_MORE,
    FRAME_MAGIC,
    MAX_PAYLOAD_LEN,
    MSG_AUTH_CHALLENGE,
    MSG_AUTH_HELLO,
    MSG_AUTH_OK,
    MSG_AUTH_RESPONSE,
    MSG_DUMP_CHUNK,
    MSG_DUMP_DB,
    MSG_ERROR,
    MSG_PING,
    MSG_PONG,
    MSG_QUERY,
    MSG_RESULT_END,
    MSG_USE_DB,
    PROTO_VERSION,
    _pack_str,
    _parse_dsn,
    _recv_exact,
    _unpack_str,
)


# ---------------------------------------------------------------------------
# Connection (100% compatible with sqlite3.Connection)
# ---------------------------------------------------------------------------
def _is_plaintext_tls_rejection(exc: BaseException) -> bool:
    """Strict allowlist for tls=prefer plaintext fallback: ONLY allow fallback when the peer
    rejected ClientHello as a plaintext listener (EOF/reset or non-TLS record), failing closed
    on TLS fatal alerts, certificate verification errors, and timeouts."""
    if isinstance(exc, (ssl.SSLCertVerificationError, TimeoutError, socket.timeout)):
        return False
    if isinstance(exc, (ssl.SSLEOFError, ConnectionResetError, BrokenPipeError, ConnectionAbortedError, EOFError)):
        return True
    if isinstance(exc, ssl.SSLError):
        reason = (getattr(exc, "reason", None) or "").upper()
        msg = str(exc).lower()
        if "ALERT" in reason or "alert" in msg:
            return False
        if reason in {
            "WRONG_VERSION_NUMBER",
            "HTTP_REQUEST",
            "PACKET_LENGTH_TOO_LONG",
            "UNKNOWN_PROTOCOL",
            "UNEXPECTED_EOF_WHILE_READING",
        }:
            return True
        return (
            "wrong version number" in msg
            or "unexpected eof" in msg
            or "packet length too long" in msg
            or "http request" in msg
        )
    return False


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
        validated_ac = _validate_autocommit(autocommit)
        self._dsn = db_str
        self._closed = False
        self._broken = False
        self._detect_types = int(detect_types)
        self._check_same_thread = check_same_thread
        self._thread_id = threading.get_ident()
        self._lock = threading.RLock()
        self.row_factory: Optional[Callable[..., Any]] = None
        self._text_factory: Any = str
        self._trace_callback: Optional[Callable[[str], Any]] = None
        self._isolation_level: Optional[str] = validated_iso
        self._autocommit: Union[bool, int] = validated_ac
        self._in_transaction: bool = False
        self._explicit_tx: bool = False
        self._savepoints: List[str] = []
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
        cfg = _parse_dsn(dsn, default_timeout)
        self._engine_hint = cfg.engine_hint
        ssl_ctx: Optional[ssl.SSLContext] = None
        if cfg.use_tls:
            ssl_ctx = (
                ssl.create_default_context(cafile=cfg.ca_pem)
                if cfg.ca_pem
                else ssl.create_default_context()
            )
            ssl_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            if cfg.insecure:
                ssl_ctx.check_hostname = False
                ssl_ctx.verify_mode = ssl.CERT_NONE
        last_exc: Optional[Exception] = None
        for ep_host, ep_port in cfg.endpoints:
            try:
                self._connect_remote_endpoint(cfg, ep_host, ep_port, ssl_ctx)
                return
            except (ProgrammingError, InterfaceError, ssl.SSLCertVerificationError):
                raise
            except DatabaseError as exc:
                code = getattr(exc, "code", 0)
                if code in (1004, 1005, 1006, 1007):
                    raise
                last_exc = exc
            except Exception as exc:
                last_exc = exc
        self._broken = True
        if last_exc is not None:
            raise last_exc
        raise OperationalError("No endpoints configured in RustSQL DSN")

    def _connect_remote_endpoint(
        self,
        cfg: Any,
        ep_host: str,
        ep_port: int,
        ssl_ctx: Optional[ssl.SSLContext],
    ) -> None:
        self._broken = False
        sock = socket.create_connection((ep_host, ep_port), timeout=cfg.timeout_sec)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if ssl_ctx is not None:
                try:
                    sock = ssl_ctx.wrap_socket(sock, server_hostname=ep_host)
                except (ssl.SSLCertVerificationError, TimeoutError):
                    # Never silently downgrade tls=prefer on certificate verification failure or handshake timeout.
                    raise
                except (ssl.SSLError, OSError) as tls_exc:
                    if not cfg.prefer_tls or not _is_plaintext_tls_rejection(tls_exc):
                        raise
                    try:
                        sock.close()
                    except OSError:
                        pass
                    sock = socket.create_connection((ep_host, ep_port), timeout=cfg.timeout_sec)
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self._sock = sock

            hello = (
                struct.pack(">H", PROTO_VERSION)
                + _pack_str(cfg.username)
                + _pack_str(cfg.database)
                + struct.pack(">I", 0)
            )
            self._write_frame(MSG_AUTH_HELLO, 0, hello)

            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_AUTH_CHALLENGE or len(payload) < 32:
                raise OperationalError(f"Expected AuthChallenge, got 0x{mt:02x}")
            nonce = payload[:32]

            key = hashlib.sha256(cfg.password.encode("utf-8")).digest()
            mac = hmac.new(key, nonce, hashlib.sha256).digest()
            self._write_frame(MSG_AUTH_RESPONSE, 0, mac)

            mt, _, payload = self._read_frame()
            if mt == MSG_ERROR:
                self._raise_error(payload)
            if mt != MSG_AUTH_OK or len(payload) < 8:
                raise OperationalError(f"Expected AuthOk, got 0x{mt:02x}")
            (self.session_id,) = struct.unpack_from(">Q", payload, 0)
            self.database, _ = _unpack_str(memoryview(payload), 8)
        except BaseException:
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
        val = _validate_autocommit(val)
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
        self._savepoints.clear()

    def _mark_tx_if_failed_multi_stmt(self, sql: str) -> None:
        stmts = _split_sql_statements(sql)
        if len(stmts) <= 1:
            return
        for stmt in stmts:
            toks = _leading_tokens(stmt, 1)
            if not toks:
                continue
            if toks[0] == "BEGIN":
                self._in_transaction = True
                self._explicit_tx = True
            elif toks[0] == "SAVEPOINT":
                self._in_transaction = True

    def _update_tx_state_after_sql(self, sql: str) -> None:
        for stmt in _split_sql_statements(sql):
            toks = _lex_head_tokens(stmt, 5)
            if not toks:
                continue
            kw = toks[0].upper()
            if kw == "BEGIN":
                self._in_transaction = True
                self._explicit_tx = True
            elif kw == "SAVEPOINT":
                self._in_transaction = True
                self._savepoints.append(toks[1].lower() if len(toks) >= 2 else "")
            elif kw == "RELEASE":
                if len(toks) >= 3 and toks[1].upper() == "SAVEPOINT":
                    name = toks[2].lower()
                elif len(toks) >= 2:
                    name = toks[1].lower()
                else:
                    name = ""
                found = -1
                for idx in range(len(self._savepoints) - 1, -1, -1):
                    if self._savepoints[idx] == name:
                        found = idx
                        break
                if found >= 0:
                    del self._savepoints[found:]
                elif self._savepoints:
                    self._savepoints.pop()
                if not self._explicit_tx and not self._savepoints:
                    self._in_transaction = False
            elif kw in ("COMMIT", "END"):
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoints.clear()
            elif kw == "ROLLBACK":
                idx = 1
                if idx < len(toks) and toks[idx].upper() == "TRANSACTION":
                    idx += 1
                if idx < len(toks) and toks[idx].upper() == "TO":
                    idx += 1
                    if idx < len(toks) and toks[idx].upper() == "SAVEPOINT":
                        idx += 1
                    if idx < len(toks):
                        target = toks[idx].lower()
                        for pos in range(len(self._savepoints) - 1, -1, -1):
                            if self._savepoints[pos] == target:
                                del self._savepoints[pos + 1 :]
                                break
                    continue
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoints.clear()

    def cursor(self, factory: Optional[Callable[..., Any]] = None) -> Cursor:
        self._check_open()
        if factory is not None:
            if (
                not self.is_remote
                and self._local_conn is not None
                and isinstance(factory, type)
                and issubclass(factory, _stdlib_sqlite3.Cursor)
                and not issubclass(factory, Cursor)
            ):
                return self._local_conn.cursor(factory)  # type: ignore[return-value]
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
                    try:
                        self._raise_error(resp)
                    except Error as exc:
                        if "no transaction is active" not in str(exc).lower():
                            raise
                elif mt != MSG_RESULT_END:
                    self._mark_broken()
                    raise OperationalError(f"Unexpected ROLLBACK reply 0x{mt:02x}")
                self._in_transaction = False
                self._explicit_tx = False
                self._savepoints.clear()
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
                self._backup_remote_to_file(os.fspath(target), progress=progress, name=name)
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

    def _backup_remote_to_file(
        self,
        target_path: str,
        *,
        progress: Optional[Callable[[int, int, int], Any]],
        name: str,
    ) -> None:
        if name != "main":
            raise OperationalError(f"unknown database {name}")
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
            if self._local_conn is not None:
                # Close local SQLite handle before marking _closed so cross-thread close
                # errors do not brick the owning thread or leak the handle.
                self._local_conn.close()
                self._local_conn = None
            self._closed = True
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
        except BaseException:
            self._mark_broken()
            raise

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
        except BaseException:
            self._mark_broken()
            raise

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


__all__ = [
    "LEGACY_TRANSACTION_CONTROL",
    "PARSE_COLNAMES",
    "PARSE_DECLTYPES",
    "SQLITE_CONSTANTS",
    "Binary",
    "Connection",
    "Cursor",
    "DatabaseError",
    "DataError",
    "Date",
    "DateFromTicks",
    "Error",
    "IntegrityError",
    "InterfaceError",
    "InternalError",
    "NotSupportedError",
    "OperationalError",
    "ProgrammingError",
    "Row",
    "RustSqlError",
    "Time",
    "TimeFromTicks",
    "Timestamp",
    "TimestampFromTicks",
    "Warning",
    "apilevel",
    "complete_statement",
    "connect",
    "paramstyle",
    "register_adapter",
    "register_converter",
    "sqlite_version",
    "sqlite_version_info",
    "threadsafety",
]
