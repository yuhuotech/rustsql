<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Dual-mode drop-in replacement for PHP's \SQLite3Stmt.
 */
class SQLite3Stmt
{
    private SQLite3 $db;
    private string $sql;
    private ?\SQLite3Stmt $local;
    private ?int $remoteStmtId;
    private int $paramCount;
    private bool $closed = false;

    /** @var array<int|string, mixed> */
    private array $boundValues = [];
    /** @var array<int|string, array{ref: mixed, type: int}> */
    private array $boundParams = [];

    public function __construct(
        SQLite3 $db,
        string $sql,
        ?\SQLite3Stmt $local,
        ?int $remoteStmtId,
        int $paramCount
    ) {
        $this->db = $db;
        $this->sql = $sql;
        $this->local = $local;
        $this->remoteStmtId = $remoteStmtId;
        $this->paramCount = $paramCount;
    }

    public function __destruct()
    {
        $this->close();
    }

    public function bindValue(string|int $param, mixed $value, int $type = SQLite3::TEXT): bool
    {
        if ($this->local !== null) {
            return $this->local->bindValue($param, $value, $type);
        }
        unset($this->boundParams[$param]);
        $this->boundValues[$param] = self::coerce($value, $type);
        return true;
    }

    public function bindParam(string|int $param, mixed &$var, int $type = SQLite3::TEXT): bool
    {
        if ($this->local !== null) {
            return $this->local->bindParam($param, $var, $type);
        }
        unset($this->boundValues[$param]);
        $this->boundParams[$param] = ['ref' => &$var, 'type' => $type];
        return true;
    }

    public function clear(): bool
    {
        if ($this->local !== null) {
            return $this->local->clear();
        }
        $this->boundValues = [];
        $this->boundParams = [];
        return true;
    }

    public function reset(): bool
    {
        if ($this->local !== null) {
            return $this->local->reset();
        }
        return true;
    }

    public function paramCount(): int
    {
        return $this->local !== null ? $this->local->paramCount() : $this->paramCount;
    }

    public function readOnly(): bool
    {
        if ($this->local !== null) {
            return $this->local->readOnly();
        }
        $up = strtoupper(ltrim($this->sql));
        return str_starts_with($up, 'SELECT') || str_starts_with($up, 'WITH') || str_starts_with($up, 'EXPLAIN');
    }

    public function getSQL(bool $expand = false): string|false
    {
        if ($this->local !== null) {
            return $this->local->getSQL($expand);
        }
        return $this->sql;
    }

    public function execute(): SQLite3Result|false
    {
        try {
            if ($this->closed) {
                throw new Exception('SQLite3Stmt is closed');
            }
            if ($this->local !== null) {
                $res = $this->local->execute();
                return $res === false ? false : new SQLite3Result($res, null);
            }
            $merged = $this->boundValues;
            foreach ($this->boundParams as $k => $entry) {
                $merged[$k] = self::coerce($entry['ref'], $entry['type']);
            }
            $params = null;
            if ($merged !== []) {
                $hasNamed = false;
                $hasPos = false;
                foreach (array_keys($merged) as $k) {
                    if (is_string($k)) {
                        $hasNamed = true;
                    } else {
                        $hasPos = true;
                    }
                }
                if ($hasNamed && $hasPos) {
                    throw new Exception('Cannot mix positional and named parameters');
                }
                if (!$hasNamed) {
                    $keys = array_keys($merged);
                    $minKey = min($keys);
                    $maxKey = max($keys);
                    if ($minKey < 0) {
                        throw new Exception("Invalid positional parameter index: {$minKey}");
                    }
                    $start = $minKey === 0 ? 0 : 1;
                    $dense = [];
                    for ($i = $start; $i <= $maxKey; $i++) {
                        $dense[] = array_key_exists($i, $merged) ? $merged[$i] : null;
                    }
                    $params = $dense;
                } else {
                    $params = $merged;
                }
            }
            assert($this->remoteStmtId !== null);
            $res = $this->db->wire()->executePrepared($this->remoteStmtId, $params, null, $this->sql);
            return new SQLite3Result(null, $res);
        } catch (\Throwable $e) {
            return $this->db->handleError($e, false);
        }
    }

    public function close(): bool
    {
        if ($this->closed) {
            return true;
        }
        $this->closed = true;
        if ($this->local !== null) {
            return $this->local->close();
        }
        if ($this->remoteStmtId !== null && $this->db->isRemote()) {
            $this->db->wire()->closePrepared($this->remoteStmtId);
        }
        return true;
    }

    private static function coerce(mixed $value, int $type): mixed
    {
        if ($type === SQLite3::NULL || $value === null) {
            return null;
        }
        if ($type === SQLite3::INTEGER) {
            return (int)$value;
        }
        if ($type === SQLite3::FLOAT) {
            return (float)$value;
        }
        if ($type === SQLite3::BLOB) {
            return new Blob((string)$value);
        }
        return (string)$value;
    }
}
