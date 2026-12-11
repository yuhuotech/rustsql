"""DB-API 2.0 constants, exception hierarchy, isolation validation, and Row implementation."""

from __future__ import annotations

import sqlite3 as _stdlib_sqlite3
from typing import Any, Dict, Iterator, List, Optional, Tuple, Union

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


def _validate_autocommit(val: Any) -> Union[bool, int]:
    if type(val) is bool or (type(val) is int and val == LEGACY_TRANSACTION_CONTROL):
        return val
    raise ValueError("autocommit must be True, False, or LEGACY_TRANSACTION_CONTROL")


def _lookup_adapter(obj: Any) -> Any:
    proto = getattr(_stdlib_sqlite3, "PrepareProtocol", None)
    adapters = getattr(_stdlib_sqlite3, "adapters", None)
    if adapters is not None and proto is not None:
        for cls in type(obj).__mro__:
            fn = adapters.get((cls, proto))
            if fn is not None:
                # Avoid invoking Python 3.12+ deprecated built-in sqlite3 date/datetime adapters
                if getattr(fn, "__module__", "") == "sqlite3.dbapi2":
                    continue
                return fn(obj)
    conform = getattr(obj, "__conform__", None)
    if callable(conform) and proto is not None:
        adapted = conform(proto)
        if adapted is not None:
            return adapted
    return _UNSET


def _lookup_converter(typename: str) -> Any:
    converters = getattr(_stdlib_sqlite3, "converters", None)
    if converters is None:
        return None
    return converters.get(typename.strip().upper())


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
    if code == 1999:  # Internal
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
