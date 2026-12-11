import { SqliteError, isPlainObject } from "./wire.mjs";

const INTROSPECTION_PRAGMAS = new Set([
  "table_info",
  "table_xinfo",
  "table_list",
  "index_list",
  "index_info",
  "index_xinfo",
  "foreign_key_list",
  "foreign_key_check",
  "database_list",
  "collation_list",
  "function_list",
  "module_list",
  "pragma_list",
  "compile_options",
  "integrity_check",
  "quick_check",
]);

const READ_SETTING_PRAGMAS = new Set([
  "journal_mode",
  "synchronous",
  "foreign_keys",
  "cache_size",
  "page_size",
  "page_count",
  "freelist_count",
  "schema_version",
  "user_version",
  "application_id",
  "encoding",
  "busy_timeout",
  "query_only",
  "temp_store",
  "mmap_size",
  "wal_autocheckpoint",
  "max_page_count",
  "auto_vacuum",
  "data_version",
  "read_uncommitted",
]);

export function leadingSqlTokens(sql, maxTokens = 4) {
  const n = sql.length;
  const out = [];
  for (let i = 0; i < n && out.length < maxTokens; ) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
    } else if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
    } else if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      out.push(sql.slice(i, j).toUpperCase());
      i = j;
    } else {
      break;
    }
  }
  return out;
}

export function lexStmtHeadTokens(sql, maxTokens = 5) {
  const n = sql.length;
  const out = [];
  for (let i = 0; i < n && out.length < maxTokens; ) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
    } else if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
    } else if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else if (ch === '"' || ch === "`" || ch === "'") {
      const q = ch;
      i++;
      let buf = "";
      while (i < n) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) {
            buf += q;
            i += 2;
            continue;
          }
          i++;
          break;
        }
        buf += sql[i++];
      }
      out.push(buf);
    } else if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      if (end === -1) {
        out.push(sql.slice(i + 1));
        i = n;
      } else {
        out.push(sql.slice(i + 1, end));
        i = end + 1;
      }
    } else if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      out.push(sql.slice(i, j));
      i = j;
    } else {
      break;
    }
  }
  return out;
}

export function leadingKeyword(sql) {
  const toks = leadingSqlTokens(sql, 1);
  return toks.length > 0 ? toks[0] : "";
}

function scanSqlKeywords(sql, predicate, { topLevelOnly = false } = {}) {
  let depth = 0;
  const n = sql.length;
  for (let i = 0; i < n; ) {
    const ch = sql[i];
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      i++;
      while (i < n) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (topLevelOnly) {
      if (ch === "(") {
        depth++;
        i++;
        continue;
      }
      if (ch === ")") {
        depth = Math.max(0, depth - 1);
        i++;
        continue;
      }
    }
    if ((!topLevelOnly || depth === 0) && /[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      if (predicate(sql.slice(i, j).toUpperCase())) return true;
      i = j;
      continue;
    }
    i++;
  }
  return false;
}

function stripLeadingComments(sql) {
  const n = sql.length;
  let i = 0;
  while (i < n) {
    while (i < n && /\s/.test(sql[i])) i++;
    if (sql[i] === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
    } else if (sql[i] === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else {
      break;
    }
  }
  return sql.slice(i);
}

function skipWsComments(sql, i) {
  const n = sql.length;
  while (i < n) {
    const ch = sql[i];
    if (/\s/.test(ch)) {
      i++;
    } else if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
    } else if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      i = end === -1 ? n : end + 2;
    } else {
      break;
    }
  }
  return i;
}

function readWord(sql, i) {
  const n = sql.length;
  if (i >= n || !/[A-Za-z_]/.test(sql[i])) return ["", i];
  let j = i + 1;
  while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
  return [sql.slice(i, j).toUpperCase(), j];
}

function skipIdent(sql, i) {
  const n = sql.length;
  if (i >= n) return -1;
  const ch = sql[i];
  if (ch === '"' || ch === "`") {
    i++;
    while (i < n) {
      if (sql[i] === ch) {
        if (sql[i + 1] === ch) {
          i += 2;
          continue;
        }
        return i + 1;
      }
      i++;
    }
    return -1;
  }
  if (ch === "[") {
    const end = sql.indexOf("]", i + 1);
    return end === -1 ? -1 : end + 1;
  }
  const [w, j] = readWord(sql, i);
  return w ? j : -1;
}

function skipBalancedParens(sql, i) {
  const n = sql.length;
  if (i >= n || sql[i] !== "(") return -1;
  let depth = 1;
  i++;
  while (i < n && depth > 0) {
    const ch = sql[i];
    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      i = nl === -1 ? n : nl + 1;
      continue;
    }
    if (ch === "/" && sql[i + 1] === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end === -1) return -1;
      i = end + 2;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const q = ch;
      i++;
      while (i < n) {
        if (sql[i] === q) {
          if (sql[i + 1] === q) {
            i += 2;
            continue;
          }
          i++;
          break;
        }
        i++;
      }
      continue;
    }
    if (ch === "[") {
      const end = sql.indexOf("]", i + 1);
      i = end === -1 ? n : end + 1;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") depth--;
    i++;
  }
  return depth === 0 ? i : -1;
}

function cteMainVerb(sql) {
  const n = sql.length;
  let i = skipWsComments(sql, 0);
  let [w, j] = readWord(sql, i);
  if (w !== "WITH") return "";
  i = skipWsComments(sql, j);
  [w, j] = readWord(sql, i);
  if (w === "RECURSIVE") i = skipWsComments(sql, j);
  while (true) {
    i = skipIdent(sql, i);
    if (i < 0) return "";
    i = skipWsComments(sql, i);
    if (i < n && sql[i] === "(") {
      i = skipBalancedParens(sql, i);
      if (i < 0) return "";
      i = skipWsComments(sql, i);
    }
    [w, j] = readWord(sql, i);
    if (w !== "AS") return "";
    i = skipWsComments(sql, j);
    [w, j] = readWord(sql, i);
    if (w === "NOT") {
      i = skipWsComments(sql, j);
      const [w2, j2] = readWord(sql, i);
      if (w2 !== "MATERIALIZED") return "";
      i = skipWsComments(sql, j2);
    } else if (w === "MATERIALIZED") {
      i = skipWsComments(sql, j);
    }
    i = skipBalancedParens(sql, i);
    if (i < 0) return "";
    i = skipWsComments(sql, i);
    if (i < n && sql[i] === ",") {
      i = skipWsComments(sql, i + 1);
      continue;
    }
    break;
  }
  return readWord(sql, i)[0];
}

function isReadonlyPragmaStmt(stmt) {
  const s = stripLeadingComments(stmt).trimStart();
  const rest = s.replace(/^PRAGMA\b/i, "").trim().replace(/;+$/, "").trim();
  if (!rest || rest.includes("=")) return false;
  const parenIdx = rest.indexOf("(");
  const namePart = (parenIdx === -1 ? rest : rest.slice(0, parenIdx)).trim();
  const dotIdx = namePart.lastIndexOf(".");
  const rawName = (dotIdx === -1 ? namePart : namePart.slice(dotIdx + 1))
    .trim()
    .replace(/^["`\[\]]+|["`\[\]]+$/g, "");
  const lower = rawName.toLowerCase();
  if (!lower) return false;
  if (parenIdx !== -1) {
    return INTROSPECTION_PRAGMAS.has(lower);
  }
  return INTROSPECTION_PRAGMAS.has(lower) || READ_SETTING_PRAGMAS.has(lower);
}

function isSingleStmtReadonly(stmt) {
  const kw = leadingKeyword(stmt);
  if (kw === "SELECT" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "WITH") {
    const verb = cteMainVerb(stmt);
    return verb === "SELECT" || verb === "VALUES";
  }
  if (kw === "PRAGMA") {
    return isReadonlyPragmaStmt(stmt);
  }
  return false;
}

export function isReaderSql(sql) {
  const stmts = splitSqlStatements(sql);
  if (stmts.length === 0) return false;
  const first = stmts[0];
  const kw = leadingKeyword(first);
  if (kw === "SELECT" || kw === "VALUES" || kw === "EXPLAIN" || kw === "SHOW") {
    return true;
  }
  if (kw === "WITH") {
    const verb = cteMainVerb(first);
    if (verb === "SELECT" || verb === "VALUES") return true;
    return scanSqlKeywords(first, (tok) => tok === "RETURNING");
  }
  if (kw === "PRAGMA") {
    return isReadonlyPragmaStmt(first);
  }
  return scanSqlKeywords(first, (tok) => tok === "RETURNING");
}

export function isReadonlySql(sql) {
  const stmts = splitSqlStatements(sql);
  if (stmts.length === 0) return true;
  return stmts.every(isSingleStmtReadonly);
}

export function defineProp(obj, key, value) {
  Object.defineProperty(obj, key, {
    value,
    writable: true,
    enumerable: true,
    configurable: true,
  });
}

function isTriggerHeader(words) {
  if (words.length >= 2 && words[0] === "CREATE" && words[1] === "TRIGGER") return true;
  if (
    words.length >= 3 &&
    words[0] === "CREATE" &&
    (words[1] === "TEMP" || words[1] === "TEMPORARY") &&
    words[2] === "TRIGGER"
  ) {
    return true;
  }
  return false;
}

export function splitSqlStatements(sql) {
  const out = [];
  let start = 0;
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  const stmtWords = [];
  let isTriggerStmt = false, inTriggerBody = false, caseDepth = 0;
  const n = sql.length;
  for (let i = 0; i < n; i++) {
    const ch = sql[i];
    if (inLine) { if (ch === "\n") inLine = false; continue; }
    if (inBlock) { if (ch === "*" && sql[i + 1] === "/") { inBlock = false; i++; } continue; }
    if (inSq) { if (ch === "'" && sql[i + 1] === "'") { i++; } else if (ch === "'") { inSq = false; } continue; }
    if (inDq) { if (ch === '"' && sql[i + 1] === '"') { i++; } else if (ch === '"') { inDq = false; } continue; }
    if (inBt) { if (ch === "`" && sql[i + 1] === "`") { i++; } else if (ch === "`") { inBt = false; } continue; }
    if (inBr) { if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; continue; }
    if (ch === '"') { inDq = true; continue; }
    if (ch === "`") { inBt = true; continue; }
    if (ch === "[") { inBr = true; continue; }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const w = sql.slice(i, j).toUpperCase();
      if (stmtWords.length < 4) {
        stmtWords.push(w);
        if (!isTriggerStmt && isTriggerHeader(stmtWords)) isTriggerStmt = true;
      }
      if (isTriggerStmt) {
        if (!inTriggerBody && w === "BEGIN") {
          inTriggerBody = true;
          caseDepth = 0;
        } else if (inTriggerBody) {
          if (w === "CASE") caseDepth++;
          else if (w === "END") {
            if (caseDepth > 0) caseDepth--;
            else inTriggerBody = false;
          }
        }
      }
      i = j - 1;
      continue;
    }
    if (ch === ";" && !inTriggerBody) {
      const part = sql.slice(start, i).trim();
      if (stripLeadingComments(part).trim()) out.push(part);
      start = i + 1;
      stmtWords.length = 0;
      isTriggerStmt = false;
      inTriggerBody = false;
      caseDepth = 0;
    }
  }
  const tail = sql.slice(start).trim();
  if (stripLeadingComments(tail).trim()) out.push(tail);
  return out;
}

export function extractNamedPlaceholders(sql) {
  const full = new Set();
  const bare = new Set();
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inLine) { if (ch === "\n") inLine = false; continue; }
    if (inBlock) { if (ch === "*" && sql[i + 1] === "/") { inBlock = false; i++; } continue; }
    if (inSq) { if (ch === "'" && sql[i + 1] === "'") { i++; } else if (ch === "'") { inSq = false; } continue; }
    if (inDq) { if (ch === '"' && sql[i + 1] === '"') { i++; } else if (ch === '"') { inDq = false; } continue; }
    if (inBt) { if (ch === "`" && sql[i + 1] === "`") { i++; } else if (ch === "`") { inBt = false; } continue; }
    if (inBr) { if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; continue; }
    if (ch === '"') { inDq = true; continue; }
    if (ch === "`") { inBt = true; continue; }
    if (ch === "[") { inBr = true; continue; }
    if ((ch === ":" || ch === "@" || ch === "$") && i + 1 < sql.length && /[A-Za-z0-9_]/.test(sql[i + 1])) {
      let j = i + 1;
      while (j < sql.length && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const f = sql.slice(i, j);
      full.add(f);
      bare.add(f.slice(1));
      i = j - 1;
    }
  }
  return { full, bare };
}

export function normalizeBindArgs(args, sql, allowBareNamed, allowUnknownNamed) {
  if (args.length === 0) return null;
  if (args.length === 1) {
    const first = args[0];
    if (first === undefined) return [null];
    if (Array.isArray(first)) return first.map((v) => (v === undefined ? null : v));
    if (isPlainObject(first)) {
      const allowed = extractNamedPlaceholders(sql);
      const cleaned = Object.create(null);
      for (const [k, v] of Object.entries(first)) {
        const hasPrefix = k.startsWith(":") || k.startsWith("@") || k.startsWith("$");
        if (!hasPrefix && !allowBareNamed) {
          throw new SqliteError(`Bare named parameter '${k}' is disabled`, "SQLITE_RANGE", 25);
        }
        const matched = hasPrefix ? allowed.full.has(k) : allowed.bare.has(k);
        if (!matched) {
          if (allowUnknownNamed) continue;
          throw new SqliteError(`Unknown named parameter '${k}'`, "SQLITE_RANGE", 25);
        }
        defineProp(cleaned, k, v === undefined ? null : v);
      }
      return cleaned;
    }
    return [first];
  }
  return args.map((v) => (v === undefined ? null : v));
}

function rewriteSqlPlaceholders(sql, onPositional, onNamed) {
  let out = "";
  let inSq = false, inDq = false, inBt = false, inBr = false, inLine = false, inBlock = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (inLine) { out += ch; if (ch === "\n") inLine = false; continue; }
    if (inBlock) {
      out += ch;
      if (ch === "*" && sql[i + 1] === "/") { out += sql[++i]; inBlock = false; }
      continue;
    }
    if (inSq) {
      out += ch;
      if (ch === "'" && sql[i + 1] === "'") { out += sql[++i]; }
      else if (ch === "'") { inSq = false; }
      continue;
    }
    if (inDq) {
      out += ch;
      if (ch === '"' && sql[i + 1] === '"') { out += sql[++i]; }
      else if (ch === '"') { inDq = false; }
      continue;
    }
    if (inBt) {
      out += ch;
      if (ch === "`" && sql[i + 1] === "`") { out += sql[++i]; }
      else if (ch === "`") { inBt = false; }
      continue;
    }
    if (inBr) { out += ch; if (ch === "]") inBr = false; continue; }
    if (ch === "-" && sql[i + 1] === "-") { out += "--"; inLine = true; i++; continue; }
    if (ch === "/" && sql[i + 1] === "*") { out += "/*"; inBlock = true; i++; continue; }
    if (ch === "'") { inSq = true; out += ch; continue; }
    if (ch === '"') { inDq = true; out += ch; continue; }
    if (ch === "`") { inBt = true; out += ch; continue; }
    if (ch === "[") { inBr = true; out += ch; continue; }
    if (ch === "?") {
      let j = i + 1;
      while (j < sql.length && sql[j] >= "0" && sql[j] <= "9") j++;
      const token = sql.slice(i, j);
      out += onPositional(token, j > i + 1 ? Number(sql.slice(i + 1, j)) : null);
      i = j - 1;
      continue;
    }
    if ((ch === ":" || ch === "@" || ch === "$") && i + 1 < sql.length && /[A-Za-z0-9_]/.test(sql[i + 1])) {
      let j = i + 1;
      while (j < sql.length && /[A-Za-z0-9_]/.test(sql[j])) j++;
      const full = sql.slice(i, j);
      out += onNamed(full, full.slice(1));
      i = j - 1;
      continue;
    }
    out += ch;
  }
  return out;
}

export function expandSqlForDebug(sql, params) {
  if (!params) return sql;
  const fmt = (v) => {
    if (v === null || v === undefined) return "NULL";
    if (typeof v === "boolean") return v ? "1" : "0";
    if (typeof v === "number" || typeof v === "bigint") return String(v);
    if (typeof v === "string") return `'${v.replace(/'/g, "''")}'`;
    if (Buffer.isBuffer(v)) return `X'${v.toString("hex").toUpperCase()}'`;
    if (ArrayBuffer.isView(v)) {
      return `X'${Buffer.from(v.buffer, v.byteOffset, v.byteLength).toString("hex").toUpperCase()}'`;
    }
    return String(v);
  };
  const isArr = Array.isArray(params);
  let posIdx = 0;
  return rewriteSqlPlaceholders(
    sql,
    (token, explicitNum) => {
      if (!isArr) return token;
      if (explicitNum !== null) {
        const idx = explicitNum - 1;
        posIdx = Math.max(posIdx, idx + 1);
        return idx >= 0 && idx < params.length ? fmt(params[idx]) : token;
      }
      return posIdx < params.length ? fmt(params[posIdx++]) : "?";
    },
    (full, bare) => {
      if (isArr) return full;
      if (Object.prototype.hasOwnProperty.call(params, full)) return fmt(params[full]);
      if (Object.prototype.hasOwnProperty.call(params, bare)) return fmt(params[bare]);
      return full;
    }
  );
}

export function replacePlaceholdersWithNull(sql) {
  return rewriteSqlPlaceholders(
    sql,
    () => "NULL",
    () => "NULL"
  );
}

export function inferPrimaryTable(sql) {
  const m = /\bFROM\s+[`"\[]?([A-Za-z_][A-Za-z0-9_]*)[`"\]]?/i.exec(sql);
  return m ? m[1] : "$";
}

export function normalizeCell(v) {
  if (v instanceof Uint8Array && !Buffer.isBuffer(v)) {
    return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
  }
  return v;
}

export function normalizeLocalBindVal(v) {
  if (v === undefined) return null;
  if (typeof v === "boolean") return v ? 1 : 0;
  if (ArrayBuffer.isView(v) && !(v instanceof Uint8Array)) {
    return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
  }
  return v;
}

export function formatRows(columns, rows, mode, fallbackTable) {
  if (mode === "raw") {
    return rows.map((r) => r.map(normalizeCell));
  }
  if (mode === "pluck") return rows.map((r) => normalizeCell(r[0]));
  const colNames = columns.map((c) => c.name);
  if (mode === "expand") {
    const out = new Array(rows.length);
    for (let i = 0; i < rows.length; i++) {
      const r = rows[i];
      const nested = {};
      for (let c = 0; c < colNames.length; c++) {
        const tbl = (columns[c] && columns[c].table) || fallbackTable || "$";
        if (!Object.prototype.hasOwnProperty.call(nested, tbl)) defineProp(nested, tbl, {});
        defineProp(nested[tbl], colNames[c], normalizeCell(r[c]));
      }
      out[i] = nested;
    }
    return out;
  }
  const out = new Array(rows.length);
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    const obj = {};
    for (let c = 0; c < colNames.length; c++) {
      defineProp(obj, colNames[c], normalizeCell(r[c]));
    }
    out[i] = obj;
  }
  return out;
}
