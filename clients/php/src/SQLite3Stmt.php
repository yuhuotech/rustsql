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
        try {
            $this->close();
        } catch (\Throwable) {
        }
    }

    /** @var array<int|string, array{ref: mixed, type: int}> */
    private array $localBoundParams = [];

    private static function unsetNamedVariants(array &$arr, string|int $param): void
    {
        unset($arr[$param]);
        if (is_string($param)) {
            $first = $param !== '' ? $param[0] : '';
            $bare = ($first === ':' || $first === '@' || $first === '$') ? substr($param, 1) : $param;
            unset($arr[$bare], $arr[':' . $bare], $arr['@' . $bare], $arr['$' . $bare]);
        }
    }

    public function bindValue(string|int $param, mixed $value, int $type = 0): bool
    {
        if ($this->local !== null) {
            self::unsetNamedVariants($this->localBoundParams, $param);
            if ($value instanceof Blob) {
                return $this->local->bindValue($param, $value->data, SQLite3::BLOB);
            }
            if ($type === 0) {
                return $this->local->bindValue($param, $value);
            }
            return $this->local->bindValue($param, $value, $type);
        }
        self::unsetNamedVariants($this->boundParams, $param);
        self::unsetNamedVariants($this->boundValues, $param);
        $this->boundValues[$param] = self::coerce($value, $type);
        return true;
    }

    public function bindParam(string|int $param, mixed &$var, int $type = 0): bool
    {
        if ($this->local !== null) {
            self::unsetNamedVariants($this->localBoundParams, $param);
            // Bind immediately against native SQLite3Stmt so invalid parameter names/indices
            // return false right away and getSQL(true) reflects bound values before execute().
            // Also keep the reference so mutating `$var` to a RustSql\Blob before execute()
            // still re-binds as SQLITE3_BLOB cleanly.
            if ($var instanceof Blob) {
                $ok = $this->local->bindValue($param, $var->data, SQLite3::BLOB);
            } elseif ($type === 0) {
                $ok = $this->local->bindParam($param, $var);
            } else {
                $ok = $this->local->bindParam($param, $var, $type);
            }
            if (!$ok) {
                return false;
            }
            $this->localBoundParams[$param] = ['ref' => &$var, 'type' => $type];
            return true;
        }
        self::unsetNamedVariants($this->boundValues, $param);
        self::unsetNamedVariants($this->boundParams, $param);
        $this->boundParams[$param] = ['ref' => &$var, 'type' => $type];
        return true;
    }

    public function clear(): bool
    {
        if ($this->local !== null) {
            $this->localBoundParams = [];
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
        return WireClient::isReadOnlySql($this->sql);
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
            $this->db->clearError();
            if ($this->closed) {
                throw new Exception('SQLite3Stmt is closed');
            }
            if ($this->local !== null) {
                foreach ($this->localBoundParams as $k => $entry) {
                    $val = $entry['ref'];
                    if ($val instanceof Blob) {
                        $ok = $this->local->bindValue($k, $val->data, SQLite3::BLOB);
                        if (!$ok) {
                            throw new Exception("Failed to bind Blob parameter '{$k}'");
                        }
                    } elseif ($entry['type'] === 0) {
                        $ok = $this->local->bindValue($k, $val);
                        if (!$ok) {
                            throw new Exception("Failed to bind parameter '{$k}'");
                        }
                    } else {
                        $ok = $this->local->bindValue($k, $val, $entry['type']);
                        if (!$ok) {
                            throw new Exception("Failed to bind parameter '{$k}'");
                        }
                    }
                }
                $res = $this->local->execute();
                return $res === false ? false : new SQLite3Result($res, null);
            }
            $this->db->checkRemoteWriteAllowed($this->sql);
            $merged = $this->boundValues;
            foreach ($this->boundParams as $k => $entry) {
                $merged[$k] = self::coerce($entry['ref'], $entry['type']);
            }
            $params = WireClient::normalizeParams($merged);
            if ($this->remoteStmtId === null) {
                throw new Exception('SQLite3Stmt has no prepared remote handle');
            }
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
        if ($this->remoteStmtId !== null && $this->db->isRemote() && !$this->db->isClosed()) {
            try {
                $this->db->wire()->closePrepared($this->remoteStmtId);
            } catch (\Throwable) {
            }
        }
        return true;
    }

    private static function coerce(mixed $value, int $type): mixed
    {
        if ($type === SQLite3::NULL || $value === null) {
            return null;
        }
        if ($value instanceof Blob) {
            return $value;
        }
        if ($type === 0) {
            if (is_bool($value)) {
                return $value ? 1 : 0;
            }
            if (is_int($value) || is_float($value)) {
                return $value;
            }
            return (string)$value;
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
