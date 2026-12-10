"""Pure-Python DB-API 2.0 native driver for RustSQL (`rustsql://user:pass@host:6330/db`)."""

from __future__ import annotations

import hashlib
import hmac
import socket
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, unquote, urlparse

PROTO_VERSION = 1
FRAME_MAGIC = b"RS"
MAX_PAYLOAD_LEN = 64 * 1024 * 1024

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


class RustSqlError(Exception):
    def __init__(self, message: str, code: int = 0, sqlite_code: int = 0) -> None:
        super().__init__(message)
        self.code = code
        self.sqlite_code = sqlite_code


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
    raise RustSqlError(f"Unsupported parameter type: {type(v).__name__}")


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


def _unpack_value(buf: memoryview, pos: int) -> Tuple[Any, int]:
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
        return _unpack_str(buf, pos)
    if tag == 4:
        (n,) = struct.unpack_from(">I", buf, pos)
        pos += 4
        return bytes(buf[pos : pos + n]), pos + n
    raise RustSqlError(f"Invalid value tag: {tag}")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < n:
        data = sock.recv(n - len(chunks))
        if not data:
            raise RustSqlError("Connection closed unexpectedly")
        chunks.extend(data)
    return bytes(chunks)


class Cursor:
    def __init__(self, conn: "Connection") -> None:
        self._conn = conn
        self.description: Optional[List[Tuple[str, str, None, None, None, None, None]]] = None
        self.rowcount: int = -1
        self.lastrowid: int = 0
        self.last_engine: str = "SQLITE"
        self.last_elapsed_us: int = 0
        self._rows: List[Tuple[Any, ...]] = []
        self._pos: int = 0

    def execute(
        self,
        sql: str,
        params: Optional[Union[Sequence[Any], Dict[str, Any]]] = None,
        engine: Optional[str] = None,
    ) -> "Cursor":
        hint = self._conn._engine_hint
        if engine == "olap":
            hint = 1
        elif engine == "sqlite":
            hint = 2
        elif engine == "auto":
            hint = 0

        payload = bytes([hint]) + _pack_str(sql) + _pack_params(params)
        self._conn._write_frame(MSG_QUERY, 0, payload)
        self._read_result()
        return self

    def executemany(self, sql: str, seq_of_params: Sequence[Any]) -> "Cursor":
        self._conn._write_frame(MSG_PREPARE, 0, _pack_str(sql))
        mt, _, resp = self._conn._read_frame()
        if mt == MSG_ERROR:
            self._conn._raise_error(resp)
        stmt_id, _ = struct.unpack_from(">II", resp, 0)
        total_affected = 0
        try:
            for p in seq_of_params:
                payload = struct.pack(">IB", stmt_id, self._conn._engine_hint) + _pack_params(p)
                self._conn._write_frame(MSG_EXECUTE, 0, payload)
                self._read_result()
                if self.rowcount > 0:
                    total_affected += self.rowcount
        finally:
            self._conn._write_frame(MSG_CLOSE_STMT, 0, struct.pack(">I", stmt_id))
        self.rowcount = total_affected
        return self

    def _read_result(self) -> None:
        self.description = None
        self._rows = []
        self._pos = 0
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
                    desc.append((name, decl, None, None, None, None, None))
                self.description = desc
            elif mt == MSG_ROW_CHUNK:
                row_count, col_count = struct.unpack_from(">II", mv, 0)
                pos = 8
                for _ in range(row_count):
                    row = []
                    for _ in range(col_count):
                        val, pos = _unpack_value(mv, pos)
                        row.append(val)
                    self._rows.append(tuple(row))
            elif mt == MSG_RESULT_END:
                engine_byte, affected, last_id, total_rows, elapsed_us = struct.unpack_from(
                    ">BQqQQ", mv, 0
                )
                self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                self.lastrowid = last_id
                self.last_elapsed_us = elapsed_us
                self.rowcount = int(total_rows if self.description is not None else affected)
                return
            elif mt == MSG_ERROR:
                self._conn._raise_error(payload)
            else:
                raise RustSqlError(f"Unexpected message type 0x{mt:02x}")

    def fetchone(self) -> Optional[Tuple[Any, ...]]:
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchmany(self, size: int = 1) -> List[Tuple[Any, ...]]:
        end = min(len(self._rows), self._pos + size)
        out = self._rows[self._pos : end]
        self._pos = end
        return out

    def fetchall(self) -> List[Tuple[Any, ...]]:
        out = self._rows[self._pos :]
        self._pos = len(self._rows)
        return out

    def close(self) -> None:
        self._rows.clear()

    def __enter__(self) -> "Cursor":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


class Connection:
    def __init__(self, dsn: str) -> None:
        u = urlparse(dsn)
        if u.scheme != "rustsql":
            raise RustSqlError(f"Unsupported DSN scheme: {u.scheme!r}")
        host = u.hostname or "127.0.0.1"
        port = u.port or 6330
        username = unquote(u.username) if u.username else "root"
        password = unquote(u.password) if u.password else ""
        database = u.path.lstrip("/").split("/")[0] or "default"
        qs = parse_qs(u.query)
        timeout_sec = int(qs.get("timeout_ms", ["10000"])[0]) / 1000.0
        eng = qs.get("engine", ["auto"])[0].lower()
        self._engine_hint = 1 if eng == "olap" else (2 if eng == "sqlite" else 0)

        self._sock = socket.create_connection((host, port), timeout=timeout_sec)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

        # 1. AuthHello
        hello = (
            struct.pack(">H", PROTO_VERSION)
            + _pack_str(username)
            + _pack_str(database)
            + struct.pack(">I", 0)
        )
        self._write_frame(MSG_AUTH_HELLO, 0, hello)

        # 2. AuthChallenge
        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        if mt != MSG_AUTH_CHALLENGE:
            raise RustSqlError(f"Expected AuthChallenge, got 0x{mt:02x}")
        nonce = payload[:32]

        # 3. AuthResponse
        key = hashlib.sha256(password.encode("utf-8")).digest()
        mac = hmac.new(key, nonce, hashlib.sha256).digest()
        self._write_frame(MSG_AUTH_RESPONSE, 0, mac)

        # 4. AuthOk
        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        if mt != MSG_AUTH_OK:
            raise RustSqlError(f"Expected AuthOk, got 0x{mt:02x}")
        (self.session_id,) = struct.unpack_from(">Q", payload, 0)
        self.database, _ = _unpack_str(memoryview(payload), 8)

    def cursor(self) -> Cursor:
        return Cursor(self)

    def execute(
        self,
        sql: str,
        params: Optional[Union[Sequence[Any], Dict[str, Any]]] = None,
        engine: Optional[str] = None,
    ) -> Cursor:
        return self.cursor().execute(sql, params, engine=engine)

    def ping(self) -> None:
        self._write_frame(MSG_PING, 0, b"")
        mt, _, payload = self._read_frame()
        if mt == MSG_ERROR:
            self._raise_error(payload)
        if mt != MSG_PONG:
            raise RustSqlError(f"Unexpected ping reply 0x{mt:02x}")

    def commit(self) -> None:
        self.execute("COMMIT")

    def rollback(self) -> None:
        self.execute("ROLLBACK")

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "Connection":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _write_frame(self, msg_type: int, flags: int, payload: bytes) -> None:
        hdr = FRAME_MAGIC + struct.pack(">BBI", msg_type, flags, len(payload))
        self._sock.sendall(hdr + payload)

    def _read_frame(self) -> Tuple[int, int, bytes]:
        hdr = _recv_exact(self._sock, 8)
        if hdr[:2] != FRAME_MAGIC:
            raise RustSqlError(f"Invalid frame magic: {hdr[:2]!r}")
        msg_type, flags, length = struct.unpack(">BBI", hdr[2:8])
        if length > MAX_PAYLOAD_LEN:
            raise RustSqlError(f"Frame payload too large: {length}")
        payload = _recv_exact(self._sock, length) if length > 0 else b""
        return msg_type, flags, payload

    def _raise_error(self, payload: bytes) -> None:
        code, sqlite_code = struct.unpack_from(">Ii", payload, 0)
        msg, _ = _unpack_str(memoryview(payload), 8)
        raise RustSqlError(msg, code=code, sqlite_code=sqlite_code)


def connect(dsn: str) -> Connection:
    return Connection(dsn)
