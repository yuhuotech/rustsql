"""RustSQL binary wire codec and DSN parser for Python."""

from __future__ import annotations

import datetime
import socket
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qs, unquote, urlparse

from .errors import (
    _UNSET,
    DatabaseError,
    InterfaceError,
    OperationalError,
    ProgrammingError,
    _lookup_adapter,
)

# Wire protocol constants
PROTO_VERSION = 1
FRAME_MAGIC = b"RS"
MAX_PAYLOAD_LEN = 64 * 1024 * 1024
FLAG_COMPRESSED = 0x01
FLAG_ARROW_IPC = 0x02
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


@dataclass(frozen=True)
class _ParsedDsn:
    host: str
    port: int
    endpoints: Tuple[Tuple[str, int], ...]
    username: str
    password: str
    database: str
    timeout_sec: float
    engine_hint: int
    use_tls: bool
    prefer_tls: bool
    insecure: bool
    ca_pem: Optional[str]


def _parse_single_endpoint(ep: str) -> Tuple[str, int]:
    if ep.startswith("["):
        rbr = ep.find("]")
        if rbr < 0:
            raise ProgrammingError(f"Unclosed IPv6 bracket in RustSQL DSN endpoint: {ep!r}")
        h = ep[1:rbr]
        if not h:
            raise ProgrammingError("Missing IPv6 host in RustSQL DSN")
        rem = ep[rbr + 1 :]
        if not rem:
            return h, 6330
        if not rem.startswith(":"):
            raise ProgrammingError(f"Invalid IPv6 endpoint in RustSQL DSN: {ep!r}")
        p_str = rem[1:]
        try:
            p = int(p_str)
        except ValueError as exc:
            raise ProgrammingError(f"Invalid port in RustSQL DSN: {p_str!r}") from exc
        if not (1 <= p <= 65535):
            raise ProgrammingError(f"Invalid port in RustSQL DSN: {p}")
        return h, p
    if ":" in ep:
        h, p_str = ep.rsplit(":", 1)
        if not h or ":" in h:
            raise ProgrammingError(f"Invalid host endpoint in RustSQL DSN: {ep!r}")
        try:
            p = int(p_str)
        except ValueError as exc:
            raise ProgrammingError(f"Invalid port in RustSQL DSN: {p_str!r}") from exc
        if not (1 <= p <= 65535):
            raise ProgrammingError(f"Invalid port in RustSQL DSN: {p}")
        return h, p
    return ep, 6330


def _split_multi_host_dsn(dsn: str) -> Tuple[str, Tuple[Tuple[str, int], ...]]:
    if not dsn.lower().startswith("rustsql://"):
        return dsn, ()
    rest = dsn[10:]
    auth_end = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if 0 <= idx < auth_end:
            auth_end = idx
    authority = rest[:auth_end]
    suffix = rest[auth_end:]
    at = authority.rfind("@")
    if at >= 0:
        userinfo = authority[: at + 1]
        hosts_part = authority[at + 1 :]
    else:
        userinfo = ""
        hosts_part = authority
    if "," not in hosts_part:
        return dsn, ()
    endpoints = []
    first_raw = ""
    for raw_ep in hosts_part.split(","):
        ep = raw_ep.strip()
        if not ep:
            raise ProgrammingError("Empty host entry in multi-host RustSQL DSN")
        endpoints.append(_parse_single_endpoint(ep))
        if not first_raw:
            first_raw = ep
    return f"rustsql://{userinfo}{first_raw}{suffix}", tuple(endpoints)


def _parse_dsn(dsn: str, default_timeout: float) -> _ParsedDsn:
    normalized, multi_endpoints = _split_multi_host_dsn(dsn)
    u = urlparse(normalized)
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
        engine_hint = 0
    elif eng == "olap":
        engine_hint = 1
    elif eng == "sqlite":
        engine_hint = 2
    else:
        raise ProgrammingError(f"Invalid engine hint: {eng!r}")

    tls_explicit = "tls" in qs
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
        if not tls_explicit:
            use_tls = True

    endpoints = multi_endpoints if multi_endpoints else ((host, port),)
    return _ParsedDsn(
        host=host,
        port=port,
        endpoints=endpoints,
        username=username,
        password=password,
        database=database,
        timeout_sec=timeout_sec,
        engine_hint=engine_hint,
        use_tls=use_tls,
        prefer_tls=prefer_tls,
        insecure=insecure,
        ca_pem=ca_pem,
    )


def _pack_str(s: str) -> bytes:
    b = s.encode("utf-8")
    return struct.pack(">I", len(b)) + b


def _pack_bytes(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _pack_value(v: Any, _adapted: bool = False) -> bytes:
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
    if not _adapted:
        adapted = _lookup_adapter(v)
        if adapted is not _UNSET:
            return _pack_value(adapted, _adapted=True)
    if isinstance(v, datetime.datetime):
        return b"\x03" + _pack_str(v.isoformat(sep=" "))
    if isinstance(v, datetime.date):
        return b"\x03" + _pack_str(v.isoformat())
    raise InterfaceError(f"Unsupported parameter type: {type(v).__name__}")


def _pack_params(params: Optional[Union[Sequence[Any], Mapping[str, Any]]]) -> bytes:
    if params is None:
        return b"\x00"
    if isinstance(params, Mapping):
        if not params:
            return b"\x00"
        parts = [b"\x02", struct.pack(">I", len(params))]
        for k, v in params.items():
            parts.append(_pack_str(str(k)))
            parts.append(_pack_value(v))
        return b"".join(parts)
    if isinstance(params, (str, bytes, bytearray)) or not isinstance(params, Sequence):
        raise ProgrammingError("parameters are of unsupported type")
    if not params:
        return b"\x00"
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
