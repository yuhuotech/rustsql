<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Dual-mode drop-in replacement for PHP's built-in \SQLite3 extension:
 * - Local path / `:memory:` -> transparently delegates to native \SQLite3.
 * - `rustsql://user:pass@host:6330/db` -> connects remotely to RustSQL over TCP/TLS
 *   (works even in lean PHP containers without ext-sqlite3 compiled).
 */
class SQLite3
{
    public const INTEGER = 1;
    public const FLOAT = 2;
    public const TEXT = 3;
    public const BLOB = 4;
    public const NULL = 5;

    public const ASSOC = 1;
    public const NUM = 2;
    public const BOTH = 3;

    public const OPEN_READONLY = 1;
    public const OPEN_READWRITE = 2;
    public const OPEN_CREATE = 4;

    private bool $isRemote = false;
    private bool $readOnly = false;
    private ?\SQLite3 $local = null;
    private ?WireClient $wire = null;
    private bool $enableExceptions = true;
    private int $lastErrorCode = 0;
    private string $lastErrorMsg = 'not an error';

    public function __construct(
        string $filename,
        int $flags = self::OPEN_READWRITE | self::OPEN_CREATE,
        string $encryptionKey = ''
    ) {
        $this->open($filename, $flags, $encryptionKey);
    }

    public function open(
        string $filename,
        int $flags = self::OPEN_READWRITE | self::OPEN_CREATE,
        string $encryptionKey = ''
    ): void {
        $trimmed = ltrim($filename);
        $ro = ($flags & self::OPEN_READONLY) !== 0 && ($flags & self::OPEN_READWRITE) === 0;
        if (stripos($trimmed, 'rustsql://') === 0 || stripos($trimmed, 'rustsql:') === 0) {
            $newWire = new WireClient($trimmed);
            $this->close();
            $this->isRemote = true;
            $this->readOnly = $ro;
            $this->wire = $newWire;
            $this->local = null;
        } else {
            $newLocal = new \SQLite3($filename, $flags, $encryptionKey);
            $newLocal->enableExceptions($this->enableExceptions);
            $this->close();
            $this->isRemote = false;
            $this->readOnly = $ro;
            $this->local = $newLocal;
            $this->wire = null;
        }
    }

    public function isRemote(): bool
    {
        return $this->isRemote;
    }

    /** @internal */
    public function isReadOnly(): bool
    {
        return $this->readOnly;
    }

    public function isClosed(): bool
    {
        return $this->isRemote
            ? ($this->wire === null || $this->wire->isClosed())
            : ($this->local === null);
    }

    /** @internal */
    public function wire(): WireClient
    {
        if ($this->wire === null || $this->wire->isClosed()) {
            throw new Exception('SQLite3 remote connection is closed or not remote');
        }
        return $this->wire;
    }

    private function requireLocal(): \SQLite3
    {
        if ($this->local === null) {
            throw new Exception('SQLite3 local connection is closed');
        }
        return $this->local;
    }

    /** @internal */
    public function checkRemoteWriteAllowed(string $sql): void
    {
        if ($this->readOnly && !WireClient::isReadOnlySql($sql)) {
            throw new Exception('attempt to write a readonly database', 1001, 8);
        }
    }

    public function close(): bool
    {
        if (!$this->isRemote) {
            $ok = $this->local !== null ? $this->local->close() : true;
            $this->local = null;
            return $ok;
        }
        if ($this->wire !== null) {
            $this->wire->close();
            $this->wire = null;
        }
        return true;
    }

    public function enableExceptions(bool $enable = false): bool
    {
        $prev = $this->enableExceptions;
        $this->enableExceptions = $enable;
        if (!$this->isRemote && $this->local !== null) {
            $this->local->enableExceptions($enable);
        }
        return $prev;
    }

    public function exec(string $query): bool
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocal()->exec($query);
            }
            $this->checkRemoteWriteAllowed($query);
            $this->wire()->query($query, null);
            return true;
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function query(string $query): SQLite3Result|false
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                $res = $this->requireLocal()->query($query);
                return $res === false ? false : new SQLite3Result($res, null);
            }
            $this->checkRemoteWriteAllowed($query);
            $res = $this->wire()->query($query, null);
            return new SQLite3Result(null, $res);
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function querySingle(string $query, bool $entireRow = false): mixed
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocal()->querySingle($query, $entireRow);
            }
            $res = $this->query($query);
            if ($res === false) {
                return false;
            }
            $row = $res->fetchArray($entireRow ? self::ASSOC : self::NUM);
            $res->finalize();
            if ($row === false) {
                return $entireRow ? [] : null;
            }
            return $entireRow ? $row : ($row[0] ?? null);
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function prepare(string $query): SQLite3Stmt|false
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                $st = $this->requireLocal()->prepare($query);
                return $st === false ? false : new SQLite3Stmt($this, $query, $st, null, 0);
            }
            $prep = $this->wire()->prepare($query);
            return new SQLite3Stmt($this, $query, null, $prep['stmtId'], $prep['paramCount']);
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function changes(): int
    {
        if (!$this->isRemote) {
            return $this->requireLocal()->changes();
        }
        return $this->wire !== null ? $this->wire->lastChanges : 0;
    }

    public function lastInsertRowID(): int
    {
        if (!$this->isRemote) {
            return $this->requireLocal()->lastInsertRowID();
        }
        return $this->wire !== null ? $this->wire->lastInsertRowid : 0;
    }

    public function lastErrorCode(): int
    {
        if (!$this->isRemote) {
            return $this->requireLocal()->lastErrorCode();
        }
        return $this->lastErrorCode;
    }

    public function lastErrorMsg(): string
    {
        if (!$this->isRemote) {
            return $this->requireLocal()->lastErrorMsg();
        }
        return $this->lastErrorMsg;
    }

    public function busyTimeout(int $milliseconds): bool
    {
        if (!$this->isRemote) {
            return $this->requireLocal()->busyTimeout($milliseconds);
        }
        return true;
    }

    public static function escapeString(string $string): string
    {
        $nul = strpos($string, "\0");
        if ($nul !== false) {
            $string = substr($string, 0, $nul);
        }
        return str_replace("'", "''", $string);
    }

    /**
     * @return array{versionString: string, versionNumber: int}
     */
    public static function version(): array
    {
        if (class_exists(\SQLite3::class)) {
            return \SQLite3::version();
        }
        return ['versionString' => '3.50.0-rustsql', 'versionNumber' => 3050000];
    }

    public function serialize(): string
    {
        if (!$this->isRemote) {
            throw new Exception('serialize() on local SQLite3 requires backup() to file');
        }
        return $this->wire()->dumpDatabase();
    }

    public function backup(SQLite3|\SQLite3|string $destination, string $sourceDatabase = 'main', string $destinationDatabase = 'main'): bool
    {
        if (is_string($destination)) {
            if ($this->isRemote) {
                $this->wire()->backup($destination);
                return true;
            }
            $local = $this->requireLocal();
            $tmp = $destination . '.rustsql.' . getmypid() . '.' . bin2hex(random_bytes(8)) . '.tmp';
            $moved = false;
            try {
                $dst = new \SQLite3($tmp);
                try {
                    $ok = $local->backup($dst, $sourceDatabase, $destinationDatabase);
                } finally {
                    $dst->close();
                }
                if (!$ok) {
                    return false;
                }
                if (!@rename($tmp, $destination)) {
                    throw new Exception("Failed moving local backup file into place: {$destination}");
                }
                $moved = true;
                return true;
            } finally {
                if (!$moved) {
                    @unlink($tmp);
                }
            }
        }

        $targetLocal = $destination instanceof self ? $destination->local : $destination;
        if ($targetLocal === null) {
            throw new Exception('backup() destination must be a local SQLite3 connection or file path');
        }
        if (!$this->isRemote) {
            return $this->requireLocal()->backup($targetLocal, $sourceDatabase, $destinationDatabase);
        }

        $wire = $this->wire();
        $tmp = tempnam(sys_get_temp_dir(), 'rustsql_php_bk_');
        if ($tmp === false) {
            throw new Exception('Failed creating temporary backup file');
        }
        @chmod($tmp, 0600);
        try {
            $wire->backup($tmp);
            $src = new \SQLite3($tmp, self::OPEN_READONLY);
            try {
                return $src->backup($targetLocal, 'main', $destinationDatabase);
            } finally {
                $src->close();
            }
        } finally {
            @unlink($tmp);
        }
    }

    public function lastEngine(): string
    {
        return $this->isRemote && $this->wire !== null ? $this->wire->lastEngine : 'SQLITE';
    }

    // --- Local-only in-process C extension hooks ---

    public function createFunction(string $name, callable $callback, int $argCount = -1, int $flags = 0): bool
    {
        if (!$this->isRemote && $this->local !== null) {
            return $this->local->createFunction($name, $callback, $argCount, $flags);
        }
        throw new Exception("createFunction('{$name}') requires local SQLite");
    }

    public function createAggregate(string $name, callable $stepCallback, callable $finalCallback, int $argCount = -1): bool
    {
        if (!$this->isRemote && $this->local !== null) {
            return $this->local->createAggregate($name, $stepCallback, $finalCallback, $argCount);
        }
        throw new Exception("createAggregate('{$name}') requires local SQLite");
    }

    public function createCollation(string $name, callable $callback): bool
    {
        if (!$this->isRemote && $this->local !== null) {
            return $this->local->createCollation($name, $callback);
        }
        throw new Exception("createCollation('{$name}') requires local SQLite");
    }

    public function loadExtension(string $name): bool
    {
        if (!$this->isRemote && $this->local !== null) {
            return $this->local->loadExtension($name);
        }
        throw new Exception("loadExtension('{$name}') requires local SQLite");
    }

    /** @internal */
    public function clearError(): void
    {
        $this->lastErrorCode = 0;
        $this->lastErrorMsg = 'not an error';
    }

    /**
     * @template T
     * @param T $fallback
     * @return T
     * @internal
     */
    public function handleError(\Throwable $e, mixed $fallback): mixed
    {
        $this->lastErrorCode = $e instanceof Exception ? ($e->sqliteCode ?: $e->rustsqlCode ?: 1) : 1;
        $this->lastErrorMsg = $e->getMessage();
        if ($this->enableExceptions) {
            throw $e;
        }
        return $fallback;
    }
}
