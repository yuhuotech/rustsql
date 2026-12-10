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

    private static function unsetNamedVariants(array &$arr, string|int $param): void
    {
        unset($arr[$param]);
        if (is_string($param)) {
            $bare = str_starts_with($param, ':') ? substr($param, 1) : $param;
            unset($arr[$bare], $arr[':' . $bare]);
        }
    }

    public function bindValue(string|int $param, mixed $value, int $type = SQLite3::TEXT): bool
    {
        if ($this->local !== null) {
            if ($value instanceof Blob) {
                return $this->local->bindValue($param, $value->data, SQLite3::BLOB);
            }
            return $this->local->bindValue($param, $value, $type);
        }
        self::unsetNamedVariants($this->boundParams, $param);
        self::unsetNamedVariants($this->boundValues, $param);
        $this->boundValues[$param] = self::coerce($value, $type);
        return true;
    }

    public function bindParam(string|int $param, mixed &$var, int $type = SQLite3::TEXT): bool
    {
        if ($this->local !== null) {
            if ($var instanceof Blob) {
                return $this->local->bindValue($param, $var->data, SQLite3::BLOB);
            }
            return $this->local->bindParam($param, $var, $type);
        }
        self::unsetNamedVariants($this->boundValues, $param);
        self::unsetNamedVariants($this->boundParams, $param);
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
            if ($this->closed) {
                throw new Exception('SQLite3Stmt is closed');
            }
            if ($this->local !== null) {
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
