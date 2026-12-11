<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Lexical SQL scanner for statement splitting, read-only classification, and transaction tracking.
 */
final class SqlLexer
{
    /** @var array<string, bool> */
    private const INTROSPECTION_PRAGMAS = [
        'table_info' => true,
        'table_xinfo' => true,
        'table_list' => true,
        'index_list' => true,
        'index_info' => true,
        'index_xinfo' => true,
        'foreign_key_list' => true,
        'foreign_key_check' => true,
        'database_list' => true,
        'collation_list' => true,
        'function_list' => true,
        'module_list' => true,
        'pragma_list' => true,
        'compile_options' => true,
        'integrity_check' => true,
        'quick_check' => true,
    ];

    /** @var array<string, bool> */
    private const READ_SETTING_PRAGMAS = [
        'journal_mode' => true,
        'synchronous' => true,
        'foreign_keys' => true,
        'cache_size' => true,
        'page_size' => true,
        'page_count' => true,
        'freelist_count' => true,
        'schema_version' => true,
        'user_version' => true,
        'application_id' => true,
        'encoding' => true,
        'busy_timeout' => true,
        'query_only' => true,
        'temp_store' => true,
        'mmap_size' => true,
        'wal_autocheckpoint' => true,
        'max_page_count' => true,
        'auto_vacuum' => true,
        'data_version' => true,
        'read_uncommitted' => true,
    ];

    /**
     * Lexical SQL read-only check covering multi-statement scripts, CTE writes,
     * read-only transactions, and two-tier read-only PRAGMA allowlists.
     */
    public static function isReadOnlySql(string $sql): bool
    {
        $stmts = self::splitSqlStatements($sql);
        if ($stmts === []) {
            return true;
        }
        foreach ($stmts as $stmt) {
            $toks = self::leadingSqlTokens($stmt, 3);
            if ($toks === []) {
                continue;
            }
            $kw = $toks[0];
            if (
                $kw === 'SELECT'
                || $kw === 'VALUES'
                || $kw === 'EXPLAIN'
                || $kw === 'SHOW'
                || $kw === 'COMMIT'
                || $kw === 'END'
                || $kw === 'ROLLBACK'
                || $kw === 'SAVEPOINT'
                || $kw === 'RELEASE'
            ) {
                continue;
            }
            if ($kw === 'BEGIN') {
                // SQLite OPEN_READONLY permits deferred read transactions but rejects IMMEDIATE/EXCLUSIVE.
                if (isset($toks[1]) && ($toks[1] === 'IMMEDIATE' || $toks[1] === 'EXCLUSIVE')) {
                    return false;
                }
                continue;
            }
            if ($kw === 'WITH') {
                $verb = self::cteMainVerb($stmt);
                if ($verb !== 'SELECT' && $verb !== 'VALUES') {
                    return false;
                }
                continue;
            }
            if ($kw === 'PRAGMA') {
                $stripped = ltrim(self::stripLeadingComments($stmt));
                $rest = trim((string)preg_replace('/^PRAGMA\b/i', '', $stripped));
                $rest = rtrim($rest, "; \t\n\r\0\x0B");
                if ($rest === '' || str_contains($rest, '=')) {
                    return false;
                }
                $parenPos = strpos($rest, '(');
                $namePart = trim($parenPos === false ? $rest : substr($rest, 0, $parenPos));
                $dotPos = strrpos($namePart, '.');
                $rawName = trim($dotPos === false ? $namePart : substr($namePart, $dotPos + 1), "\"`[]");
                $lower = strtolower($rawName);
                if ($lower === '') {
                    return false;
                }
                if ($parenPos !== false) {
                    if (!isset(self::INTROSPECTION_PRAGMAS[$lower])) {
                        return false;
                    }
                } elseif (!isset(self::INTROSPECTION_PRAGMAS[$lower]) && !isset(self::READ_SETTING_PRAGMAS[$lower])) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return true;
    }

    /**
     * @param array<int, string> $words
     */
    private static function isTriggerHeader(array $words): bool
    {
        if (count($words) >= 2 && $words[0] === 'CREATE' && $words[1] === 'TRIGGER') {
            return true;
        }
        return count($words) >= 3
            && $words[0] === 'CREATE'
            && ($words[1] === 'TEMP' || $words[1] === 'TEMPORARY')
            && $words[2] === 'TRIGGER';
    }

    /**
     * @return array<int, string>
     */
    public static function splitSqlStatements(string $sql): array
    {
        $out = [];
        $n = strlen($sql);
        $start = 0;
        $inSq = false;
        $inDq = false;
        $inBt = false;
        $inBr = false;
        $inLine = false;
        $inBlock = false;
        /** @var array<int, string> $stmtWords */
        $stmtWords = [];
        $isTriggerStmt = false;
        $inTriggerBody = false;
        $caseDepth = 0;

        for ($i = 0; $i < $n; $i++) {
            $ch = $sql[$i];
            if ($inLine) {
                if ($ch === "\n") {
                    $inLine = false;
                }
                continue;
            }
            if ($inBlock) {
                if ($ch === '*' && $i + 1 < $n && $sql[$i + 1] === '/') {
                    $inBlock = false;
                    $i++;
                }
                continue;
            }
            if ($inSq) {
                if ($ch === "'" && $i + 1 < $n && $sql[$i + 1] === "'") {
                    $i++;
                } elseif ($ch === "'") {
                    $inSq = false;
                }
                continue;
            }
            if ($inDq) {
                if ($ch === '"' && $i + 1 < $n && $sql[$i + 1] === '"') {
                    $i++;
                } elseif ($ch === '"') {
                    $inDq = false;
                }
                continue;
            }
            if ($inBt) {
                if ($ch === '`' && $i + 1 < $n && $sql[$i + 1] === '`') {
                    $i++;
                } elseif ($ch === '`') {
                    $inBt = false;
                }
                continue;
            }
            if ($inBr) {
                if ($ch === ']') {
                    $inBr = false;
                }
                continue;
            }
            if ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $inLine = true;
                $i++;
                continue;
            }
            if ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $inBlock = true;
                $i++;
                continue;
            }
            if ($ch === "'") {
                $inSq = true;
                continue;
            }
            if ($ch === '"') {
                $inDq = true;
                continue;
            }
            if ($ch === '`') {
                $inBt = true;
                continue;
            }
            if ($ch === '[') {
                $inBr = true;
                continue;
            }
            if (ctype_alpha($ch) || $ch === '_') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $w = strtoupper(substr($sql, $i, $j - $i));
                if (count($stmtWords) < 4) {
                    $stmtWords[] = $w;
                    if (!$isTriggerStmt && self::isTriggerHeader($stmtWords)) {
                        $isTriggerStmt = true;
                    }
                }
                if ($isTriggerStmt) {
                    if (!$inTriggerBody && $w === 'BEGIN') {
                        $inTriggerBody = true;
                        $caseDepth = 0;
                    } elseif ($inTriggerBody) {
                        if ($w === 'CASE') {
                            $caseDepth++;
                        } elseif ($w === 'END') {
                            if ($caseDepth > 0) {
                                $caseDepth--;
                            } else {
                                $inTriggerBody = false;
                            }
                        }
                    }
                }
                $i = $j - 1;
                continue;
            }
            if ($ch === ';' && !$inTriggerBody) {
                $seg = trim(substr($sql, $start, $i - $start));
                if (trim(self::stripLeadingComments($seg)) !== '') {
                    $out[] = $seg;
                }
                $start = $i + 1;
                $stmtWords = [];
                $isTriggerStmt = false;
                $inTriggerBody = false;
                $caseDepth = 0;
            }
        }
        $tail = trim(substr($sql, $start));
        if (trim(self::stripLeadingComments($tail)) !== '') {
            $out[] = $tail;
        }
        return $out;
    }

    /**
     * Lex up to $maxTokens leading SQL tokens, including quoted savepoint identifiers.
     *
     * @return array<int, string>
     */
    public static function lexStmtHeadTokens(string $sql, int $maxTokens = 5): array
    {
        $n = strlen($sql);
        $i = 0;
        $out = [];
        while ($i < $n && count($out) < $maxTokens) {
            $ch = $sql[$i];
            if (ctype_space($ch)) {
                $i++;
            } elseif ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                $i = $nl === false ? $n : $nl + 1;
            } elseif ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                $i = $end === false ? $n : $end + 2;
            } elseif ($ch === '"' || $ch === '`' || $ch === "'") {
                $q = $ch;
                $i++;
                $buf = '';
                while ($i < $n) {
                    if ($sql[$i] === $q) {
                        if ($i + 1 < $n && $sql[$i + 1] === $q) {
                            $buf .= $q;
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $buf .= $sql[$i++];
                }
                $out[] = $buf;
            } elseif ($ch === '[') {
                $end = strpos($sql, ']', $i + 1);
                if ($end === false) {
                    $out[] = substr($sql, $i + 1);
                    $i = $n;
                } else {
                    $out[] = substr($sql, $i + 1, $end - $i - 1);
                    $i = $end + 1;
                }
            } elseif (ctype_alpha($ch) || $ch === '_') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $out[] = substr($sql, $i, $j - $i);
                $i = $j;
            } else {
                break;
            }
        }
        return $out;
    }

    /**
     * @return array<int, string>
     */
    public static function leadingSqlTokens(string $sql, int $maxTokens): array
    {
        $n = strlen($sql);
        $i = 0;
        $out = [];
        while ($i < $n && count($out) < $maxTokens) {
            $ch = $sql[$i];
            if (ctype_space($ch)) {
                $i++;
            } elseif ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                $i = $nl === false ? $n : $nl + 1;
            } elseif ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                $i = $end === false ? $n : $end + 2;
            } elseif (ctype_alpha($ch) || $ch === '_') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $out[] = strtoupper(substr($sql, $i, $j - $i));
                $i = $j;
            } else {
                break;
            }
        }
        return $out;
    }

    private static function skipWsComments(string $sql, int $i): int
    {
        $n = strlen($sql);
        while ($i < $n) {
            $ch = $sql[$i];
            if (ctype_space($ch)) {
                $i++;
            } elseif ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                $i = $nl === false ? $n : $nl + 1;
            } elseif ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                $i = $end === false ? $n : $end + 2;
            } else {
                break;
            }
        }
        return $i;
    }

    /**
     * @return array{0: string, 1: int}
     */
    private static function readWord(string $sql, int $i): array
    {
        $n = strlen($sql);
        if ($i >= $n || (!ctype_alpha($sql[$i]) && $sql[$i] !== '_')) {
            return ['', $i];
        }
        $j = $i + 1;
        while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
            $j++;
        }
        return [strtoupper(substr($sql, $i, $j - $i)), $j];
    }

    private static function skipIdent(string $sql, int $i): int
    {
        $n = strlen($sql);
        if ($i >= $n) {
            return -1;
        }
        $ch = $sql[$i];
        if ($ch === '"' || $ch === '`') {
            $i++;
            while ($i < $n) {
                if ($sql[$i] === $ch) {
                    if ($i + 1 < $n && $sql[$i + 1] === $ch) {
                        $i += 2;
                        continue;
                    }
                    return $i + 1;
                }
                $i++;
            }
            return -1;
        }
        if ($ch === '[') {
            $end = strpos($sql, ']', $i + 1);
            return $end === false ? -1 : $end + 1;
        }
        [$w, $j] = self::readWord($sql, $i);
        return $w !== '' ? $j : -1;
    }

    private static function skipBalancedParens(string $sql, int $i): int
    {
        $n = strlen($sql);
        if ($i >= $n || $sql[$i] !== '(') {
            return -1;
        }
        $depth = 1;
        $i++;
        while ($i < $n && $depth > 0) {
            $ch = $sql[$i];
            if ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                $i = $nl === false ? $n : $nl + 1;
                continue;
            }
            if ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                if ($end === false) {
                    return -1;
                }
                $i = $end + 2;
                continue;
            }
            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $q = $ch;
                $i++;
                while ($i < $n) {
                    if ($sql[$i] === $q) {
                        if ($i + 1 < $n && $sql[$i + 1] === $q) {
                            $i += 2;
                            continue;
                        }
                        $i++;
                        break;
                    }
                    $i++;
                }
                continue;
            }
            if ($ch === '[') {
                $end = strpos($sql, ']', $i + 1);
                $i = $end === false ? $n : $end + 1;
                continue;
            }
            if ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth--;
            }
            $i++;
        }
        return $depth === 0 ? $i : -1;
    }

    private static function cteMainVerb(string $sql): string
    {
        $n = strlen($sql);
        $i = self::skipWsComments($sql, 0);
        [$w, $j] = self::readWord($sql, $i);
        if ($w !== 'WITH') {
            return '';
        }
        $i = self::skipWsComments($sql, $j);
        [$w, $j] = self::readWord($sql, $i);
        if ($w === 'RECURSIVE') {
            $i = self::skipWsComments($sql, $j);
        }
        while (true) {
            $i = self::skipIdent($sql, $i);
            if ($i < 0) {
                return '';
            }
            $i = self::skipWsComments($sql, $i);
            if ($i < $n && $sql[$i] === '(') {
                $i = self::skipBalancedParens($sql, $i);
                if ($i < 0) {
                    return '';
                }
                $i = self::skipWsComments($sql, $i);
            }
            [$w, $j] = self::readWord($sql, $i);
            if ($w !== 'AS') {
                return '';
            }
            $i = self::skipWsComments($sql, $j);
            [$w, $j] = self::readWord($sql, $i);
            if ($w === 'NOT') {
                $i = self::skipWsComments($sql, $j);
                [$w2, $j2] = self::readWord($sql, $i);
                if ($w2 !== 'MATERIALIZED') {
                    return '';
                }
                $i = self::skipWsComments($sql, $j2);
            } elseif ($w === 'MATERIALIZED') {
                $i = self::skipWsComments($sql, $j);
            }
            $i = self::skipBalancedParens($sql, $i);
            if ($i < 0) {
                return '';
            }
            $i = self::skipWsComments($sql, $i);
            if ($i < $n && $sql[$i] === ',') {
                $i = self::skipWsComments($sql, $i + 1);
                continue;
            }
            break;
        }
        return self::readWord($sql, $i)[0];
    }

    private static function stripLeadingComments(string $sql): string
    {
        $len = strlen($sql);
        $i = 0;
        while ($i < $len) {
            while ($i < $len && ctype_space($sql[$i])) {
                $i++;
            }
            if ($i + 1 < $len && $sql[$i] === '-' && $sql[$i + 1] === '-') {
                $i += 2;
                while ($i < $len && $sql[$i] !== "\n") {
                    $i++;
                }
            } elseif ($i + 1 < $len && $sql[$i] === '/' && $sql[$i + 1] === '*') {
                $i += 2;
                while ($i + 1 < $len && !($sql[$i] === '*' && $sql[$i + 1] === '/')) {
                    $i++;
                }
                $i = ($i + 1 < $len) ? $i + 2 : $len;
            } else {
                break;
            }
        }
        return substr($sql, $i);
    }
}
