"""DB-API 2.0 / `sqlite3.Cursor`-compatible Cursor for RustSQL."""

from __future__ import annotations

import sqlite3 as _stdlib_sqlite3
import struct
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Callable, List, Optional, Sequence, Tuple, Union

from .errors import (
    LEGACY_TRANSACTION_CONTROL,
    PARSE_COLNAMES,
    PARSE_DECLTYPES,
    DatabaseError,
    ProgrammingError,
    Row,
    _UNSET,
    _lookup_converter,
)
from .sql_lexer import _is_dml_or_with_dml, _is_insert_or_replace
from .wire import (
    MSG_CLOSE_STMT,
    MSG_ERROR,
    MSG_EXECUTE,
    MSG_PREPARE,
    MSG_PREPARE_OK,
    MSG_QUERY,
    MSG_RESULT_END,
    MSG_RESULT_HEADER,
    MSG_ROW_CHUNK,
    _pack_params,
    _pack_str,
    _unpack_str,
    _unpack_value,
)

if TYPE_CHECKING:
    from .client import Connection


class Cursor:
    def __init__(self, conn: "Connection", local_cursor: Optional[_stdlib_sqlite3.Cursor] = None) -> None:
        self._conn = conn
        if local_cursor is None and not conn.is_remote and conn._local_conn is not None:
            local_cursor = conn._local_conn.cursor()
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
            hint = self._conn._engine_hint
            if engine is not None:
                eng_l = engine.lower()
                if eng_l == "olap":
                    hint = 1
                elif eng_l == "sqlite":
                    hint = 2
                elif eng_l == "auto":
                    hint = 0

            # Encode parameters before implicit BEGIN so invalid local params never open a dangling server tx.
            payload = bytes([hint]) + _pack_str(sql) + _pack_params(parameters)
            self._conn._maybe_implicit_begin(sql)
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
            if not sql or not sql.strip():
                self.rowcount = -1
                return self

            # Prepare the statement BEFORE opening an implicit BEGIN transaction so invalid SQL
            # (including with an empty parameter sequence) fails identically to local sqlite3
            # without leaving a dangling transaction open.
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
                it = iter(seq_of_parameters)
                first_param = next(it, _UNSET)
                if first_param is _UNSET:
                    self.rowcount = 0 if is_dml else -1
                    return self
                first_packed = _pack_params(first_param)
                self._conn._maybe_implicit_begin(sql)

                exec_hdr = struct.pack(">IB", stmt_id, self._conn._engine_hint)
                self._conn._write_frame(MSG_EXECUTE, 0, exec_hdr + first_packed)
                self._read_remote_result(sql, forbid_rows=True)
                if self.rowcount > 0:
                    total_affected += self.rowcount
                for p in it:
                    payload = exec_hdr + _pack_params(p)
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
            self._read_remote_result(sql_script, is_script=True)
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

    def _read_remote_result(
        self,
        sql: str,
        *,
        forbid_rows: bool = False,
        is_script: bool = False,
    ) -> None:
        self.description = None
        self._rows = []
        self._pos = 0
        seen_header = False
        tf = self._conn.text_factory
        detect_types = getattr(self._conn, "_detect_types", 0)
        col_converters: List[Optional[Callable[[bytes], Any]]] = []
        while True:
            server_err_raised = False
            try:
                mt, _, payload = self._conn._read_frame()
                mv = memoryview(payload)
                if mt == MSG_RESULT_HEADER:
                    if len(mv) < 5:
                        raise DatabaseError("Truncated ResultHeader")
                    engine_byte, col_count = struct.unpack_from(">BI", mv, 0)
                    if col_count > (len(mv) - 5) // 8:
                        raise DatabaseError(f"Invalid ResultHeader col_count: {col_count}")
                    self.last_engine = "OLAP" if engine_byte == 1 else "SQLITE"
                    pos = 5
                    desc = []
                    col_converters = []
                    for _ in range(col_count):
                        name, pos = _unpack_str(mv, pos)
                        decl, pos = _unpack_str(mv, pos)
                        conv = None
                        out_name = name
                        if detect_types & PARSE_COLNAMES:
                            lb = name.find("[")
                            if lb >= 0:
                                rb = name.find("]", lb + 1)
                                if rb > lb + 1:
                                    conv = _lookup_converter(name[lb + 1 : rb])
                                    out_name = name[:lb].rstrip()
                        if conv is None and (detect_types & PARSE_DECLTYPES) and decl:
                            decl_tok = decl.strip().split()[0].split("(")[0]
                            if decl_tok:
                                conv = _lookup_converter(decl_tok)
                        col_converters.append(conv)
                        desc.append((out_name, decl or None, None, None, None, None, None))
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
                    if affected > 0:
                        self._conn._total_changes += int(affected)
                    if is_script or self.description is not None:
                        self.rowcount = -1
                    else:
                        if _is_dml_or_with_dml(sql):
                            self.rowcount = int(affected)
                        else:
                            self.rowcount = -1
                        if _is_insert_or_replace(sql):
                            self.lastrowid = last_id
                    if any(c is not None for c in col_converters) and self._rows:
                        server_err_raised = True
                        converted_rows = []
                        for raw_row in self._rows:
                            out_row = list(raw_row)
                            for c_idx, conv in enumerate(col_converters):
                                if conv is not None and out_row[c_idx] is not None:
                                    val = out_row[c_idx]
                                    if isinstance(val, bytes):
                                        raw_b = val
                                    elif isinstance(val, str):
                                        raw_b = val.encode("utf-8")
                                    elif isinstance(val, (bytearray, memoryview)):
                                        raw_b = bytes(val)
                                    else:
                                        raw_b = str(val).encode("utf-8")
                                    out_row[c_idx] = conv(raw_b)
                            converted_rows.append(tuple(out_row))
                        self._rows = converted_rows
                    return
                elif mt == MSG_ERROR:
                    server_err_raised = True
                    self._conn._mark_tx_if_failed_multi_stmt(sql)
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
