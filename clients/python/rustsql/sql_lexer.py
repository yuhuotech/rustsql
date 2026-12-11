"""Lexical SQL scanning helpers for transaction tracking and DML detection."""

from __future__ import annotations

import re
from typing import List, Tuple

_RUSTSQL_META_DUMP_RE = re.compile(
    r'^\s*(?:CREATE\s+TABLE|INSERT\s+INTO)\s+"?_rustsql_[a-z0-9_]+"?(?:\s|\(|$)',
    re.IGNORECASE,
)


def _strip_leading_comments(sql: str) -> str:
    n = len(sql)
    i = 0
    while i < n:
        while i < n and sql[i].isspace():
            i += 1
        if i + 1 < n and sql[i] == "-" and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif i + 1 < n and sql[i] == "/" and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            break
    return sql[i:]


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


def _lex_head_tokens(sql: str, max_tokens: int = 5) -> List[str]:
    """Lex up to max_tokens leading SQL tokens, including quoted savepoint identifiers."""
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
        elif ch in ('"', "`", "'"):
            q = ch
            i += 1
            chars: List[str] = []
            while i < n:
                if sql[i] == q:
                    if i + 1 < n and sql[i + 1] == q:
                        chars.append(q)
                        i += 2
                        continue
                    i += 1
                    break
                chars.append(sql[i])
                i += 1
            out.append("".join(chars))
        elif ch == "[":
            end = sql.find("]", i + 1)
            if end == -1:
                out.append(sql[i + 1 :])
                i = n
            else:
                out.append(sql[i + 1 : end])
                i = end + 1
        elif ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (sql[j].isalnum() or sql[j] == "_"):
                j += 1
            out.append(sql[i:j])
            i = j
        else:
            break
    return out


def _leading_keyword(sql: str) -> str:
    toks = _leading_tokens(sql, 1)
    return toks[0] if toks else ""


def _is_trigger_header(words: List[str]) -> bool:
    if len(words) >= 2 and words[0] == "CREATE" and words[1] == "TRIGGER":
        return True
    if (
        len(words) >= 3
        and words[0] == "CREATE"
        and words[1] in ("TEMP", "TEMPORARY")
        and words[2] == "TRIGGER"
    ):
        return True
    return False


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
    stmt_words: List[str] = []
    is_trigger_stmt = False
    in_trigger_body = False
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
            if len(stmt_words) < 4:
                stmt_words.append(w)
                if not is_trigger_stmt and _is_trigger_header(stmt_words):
                    is_trigger_stmt = True
            if is_trigger_stmt:
                if not in_trigger_body and w == "BEGIN":
                    in_trigger_body = True
                    case_depth = 0
                elif in_trigger_body:
                    if w == "CASE":
                        case_depth += 1
                    elif w == "END":
                        if case_depth > 0:
                            case_depth -= 1
                        else:
                            in_trigger_body = False
            i = j
            continue
        if ch == ";" and not in_trigger_body:
            part = _strip_leading_comments(sql[start:i]).strip()
            if part:
                stmts.append(part)
            start = i + 1
            stmt_words.clear()
            is_trigger_stmt = False
            in_trigger_body = False
            case_depth = 0
        i += 1
    if start < n:
        part = _strip_leading_comments(sql[start:]).strip()
        if part:
            stmts.append(part)
    return stmts


def _skip_ws_comments(sql: str, i: int) -> int:
    n = len(sql)
    while i < n:
        ch = sql[i]
        if ch.isspace():
            i += 1
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            i = n if end == -1 else end + 2
        else:
            break
    return i


def _read_word(sql: str, i: int) -> Tuple[str, int]:
    n = len(sql)
    if i >= n or not (sql[i].isalpha() or sql[i] == "_"):
        return "", i
    j = i + 1
    while j < n and (sql[j].isalnum() or sql[j] == "_"):
        j += 1
    return sql[i:j].upper(), j


def _skip_ident(sql: str, i: int) -> int:
    n = len(sql)
    if i >= n:
        return -1
    ch = sql[i]
    if ch in ('"', "`"):
        i += 1
        while i < n:
            if sql[i] == ch:
                if i + 1 < n and sql[i + 1] == ch:
                    i += 2
                    continue
                return i + 1
            i += 1
        return -1
    if ch == "[":
        end = sql.find("]", i + 1)
        return -1 if end == -1 else end + 1
    w, j = _read_word(sql, i)
    return j if w else -1


def _skip_balanced_parens(sql: str, i: int) -> int:
    n = len(sql)
    if i >= n or sql[i] != "(":
        return -1
    depth = 1
    i += 1
    while i < n and depth > 0:
        ch = sql[i]
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            end = sql.find("*/", i + 2)
            if end == -1:
                return -1
            i = end + 2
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
            depth -= 1
        i += 1
    return i if depth == 0 else -1


def _cte_main_verb(sql: str) -> str:
    """Parse a SQLite `WITH [RECURSIVE] ... <VERB>` header and return the main query verb."""
    n = len(sql)
    i = _skip_ws_comments(sql, 0)
    w, j = _read_word(sql, i)
    if w != "WITH":
        return ""
    i = _skip_ws_comments(sql, j)
    w, j = _read_word(sql, i)
    if w == "RECURSIVE":
        i = _skip_ws_comments(sql, j)
    while True:
        i = _skip_ident(sql, i)
        if i < 0:
            return ""
        i = _skip_ws_comments(sql, i)
        if i < n and sql[i] == "(":
            i = _skip_balanced_parens(sql, i)
            if i < 0:
                return ""
            i = _skip_ws_comments(sql, i)
        w, j = _read_word(sql, i)
        if w != "AS":
            return ""
        i = _skip_ws_comments(sql, j)
        w, j = _read_word(sql, i)
        if w == "NOT":
            i = _skip_ws_comments(sql, j)
            w2, j2 = _read_word(sql, i)
            if w2 != "MATERIALIZED":
                return ""
            i = _skip_ws_comments(sql, j2)
        elif w == "MATERIALIZED":
            i = _skip_ws_comments(sql, j)
        i = _skip_balanced_parens(sql, i)
        if i < 0:
            return ""
        i = _skip_ws_comments(sql, i)
        if i < n and sql[i] == ",":
            i = _skip_ws_comments(sql, i + 1)
            continue
        break
    verb, _ = _read_word(sql, i)
    return verb


def _is_dml_or_with_dml(sql: str) -> bool:
    kw = _leading_keyword(sql)
    if kw in ("INSERT", "UPDATE", "DELETE", "REPLACE"):
        return True
    if kw == "WITH":
        return _cte_main_verb(sql) in ("INSERT", "UPDATE", "DELETE", "REPLACE")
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
        return _cte_main_verb(last) in ("INSERT", "REPLACE")
    return False
