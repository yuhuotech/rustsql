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

    /**
     * Lexical SQL read-only check covering multi-statement scripts, CTE writes, and read-only PRAGMAs.
     */
    public static function isReadOnlySql(string $sql): bool
    {
        $stmts = self::splitSqlStatements($sql);
        if ($stmts === []) {
            return true;
        }
        foreach ($stmts as $stmt) {
            $toks = self::leadingSqlTokens($stmt, 2);
            if ($toks === []) {
                continue;
            }
            $kw = $toks[0];
            if ($kw === 'SELECT' || $kw === 'VALUES' || $kw === 'EXPLAIN' || $kw === 'SHOW') {
                continue;
            }
            if ($kw === 'WITH') {
                if (self::sqlHasTopLevelWriteKeyword($stmt)) {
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
                if ($parenPos !== false && !isset(self::INTROSPECTION_PRAGMAS[$lower])) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return true;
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
        $sawCreate = false;
        $sawTrigger = false;
        $triggerDepth = 0;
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
                if ($triggerDepth === 0) {
                    if (!$sawCreate && $w === 'CREATE') {
                        $sawCreate = true;
                    } elseif ($sawCreate && !$sawTrigger && $w === 'TRIGGER') {
                        $sawTrigger = true;
                    } elseif ($sawTrigger && $w === 'BEGIN') {
                        $triggerDepth = 1;
                    }
                } elseif ($w === 'CASE') {
                    $caseDepth++;
                } elseif ($w === 'END') {
                    if ($caseDepth > 0) {
                        $caseDepth--;
                    } else {
                        $triggerDepth = 0;
                        $sawCreate = false;
                        $sawTrigger = false;
                    }
                }
                $i = $j - 1;
                continue;
            }
            if ($ch === ';' && $triggerDepth === 0) {
                $seg = trim(substr($sql, $start, $i - $start));
                if ($seg !== '') {
                    $out[] = $seg;
                }
                $start = $i + 1;
                $sawCreate = false;
                $sawTrigger = false;
                $caseDepth = 0;
            }
        }
        $tail = trim(substr($sql, $start));
        if ($tail !== '') {
            $out[] = $tail;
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

    private static function sqlHasTopLevelWriteKeyword(string $sql): bool
    {
        $n = strlen($sql);
        $depth = 0;
        for ($i = 0; $i < $n; $i++) {
            $ch = $sql[$i];
            if ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                if ($nl === false) {
                    break;
                }
                $i = $nl;
                continue;
            }
            if ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                if ($end === false) {
                    break;
                }
                $i = $end + 1;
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
                        break;
                    }
                    $i++;
                }
                continue;
            }
            if ($ch === '[') {
                $end = strpos($sql, ']', $i + 1);
                if ($end === false) {
                    break;
                }
                $i = $end;
                continue;
            }
            if ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth = max(0, $depth - 1);
            } elseif ($depth === 0 && (ctype_alpha($ch) || $ch === '_')) {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $tok = strtoupper(substr($sql, $i, $j - $i));
                if (in_array($tok, ['INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'CREATE', 'DROP', 'ALTER', 'ATTACH', 'DETACH', 'VACUUM'], true)) {
                    return true;
                }
                $i = $j - 1;
            }
        }
        return false;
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
