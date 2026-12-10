"""Lexical SQL scanning helpers for transaction tracking and DML detection."""

from __future__ import annotations

import re
from typing import List, Tuple

_RUSTSQL_META_DUMP_RE = re.compile(
    r'^\s*(?:CREATE\s+TABLE|INSERT\s+INTO)\s+"?_rustsql_meta"?(?:\s|\(|$)',
    re.IGNORECASE,
)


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


def _with_has_top_level_keyword(sql: str, targets: Tuple[str, ...]) -> bool:
    """Scan a `WITH ...` statement at paren depth 0 outside quotes/comments for target keywords."""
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
            if sql[i:j].upper() in targets:
                return True
            i = j
            continue
        i += 1
    return False


def _is_dml_or_with_dml(sql: str) -> bool:
    kw = _leading_keyword(sql)
    if kw in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
        return True
    if kw == "WITH":
        return _with_has_top_level_keyword(sql, ("INSERT", "UPDATE", "DELETE", "REPLACE"))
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
        return _with_has_top_level_keyword(last, ("INSERT", "REPLACE"))
    return False
