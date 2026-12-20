<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Dual-mode drop-in replacement for PHP's standard \PDO (SQLite + remote RustSQL):
 * - `sqlite:/path/to/db`, `:memory:`, or local file path -> transparently delegates to native \PDO.
 * - `rustsql://user:pass@host:6330/db` -> connects remotely to RustSQL over TCP/TLS.
 */
class PDO
{
    public const PARAM_BOOL = \PDO::PARAM_BOOL;
    public const PARAM_NULL = \PDO::PARAM_NULL;
    public const PARAM_INT = \PDO::PARAM_INT;
    public const PARAM_STR = \PDO::PARAM_STR;
    public const PARAM_LOB = \PDO::PARAM_LOB;

    public const FETCH_DEFAULT = 0;
    public const FETCH_LAZY = \PDO::FETCH_LAZY;
    public const FETCH_ASSOC = \PDO::FETCH_ASSOC;
    public const FETCH_NUM = \PDO::FETCH_NUM;
    public const FETCH_BOTH = \PDO::FETCH_BOTH;
    public const FETCH_OBJ = \PDO::FETCH_OBJ;
    public const FETCH_BOUND = \PDO::FETCH_BOUND;
    public const FETCH_COLUMN = \PDO::FETCH_COLUMN;
    public const FETCH_CLASS = \PDO::FETCH_CLASS;
    public const FETCH_INTO = \PDO::FETCH_INTO;
    public const FETCH_FUNC = \PDO::FETCH_FUNC;
    public const FETCH_NAMED = \PDO::FETCH_NAMED;
    public const FETCH_KEY_PAIR = \PDO::FETCH_KEY_PAIR;
    public const FETCH_GROUP = \PDO::FETCH_GROUP;
    public const FETCH_UNIQUE = \PDO::FETCH_UNIQUE;
    public const FETCH_CLASSTYPE = \PDO::FETCH_CLASSTYPE;
    public const FETCH_PROPS_LATE = \PDO::FETCH_PROPS_LATE;

    public const ATTR_AUTOCOMMIT = \PDO::ATTR_AUTOCOMMIT;
    public const ATTR_CASE = \PDO::ATTR_CASE;
    public const ATTR_CLIENT_VERSION = \PDO::ATTR_CLIENT_VERSION;
    public const ATTR_CONNECTION_STATUS = \PDO::ATTR_CONNECTION_STATUS;
    public const ATTR_DEFAULT_FETCH_MODE = \PDO::ATTR_DEFAULT_FETCH_MODE;
    public const ATTR_DRIVER_NAME = \PDO::ATTR_DRIVER_NAME;
    public const ATTR_ERRMODE = \PDO::ATTR_ERRMODE;
    public const ATTR_ORACLE_NULLS = \PDO::ATTR_ORACLE_NULLS;
    public const ATTR_PERSISTENT = \PDO::ATTR_PERSISTENT;
    public const ATTR_SERVER_VERSION = \PDO::ATTR_SERVER_VERSION;
    public const ATTR_STRINGIFY_FETCHES = \PDO::ATTR_STRINGIFY_FETCHES;
    public const ATTR_TIMEOUT = \PDO::ATTR_TIMEOUT;

    public const ERRMODE_SILENT = \PDO::ERRMODE_SILENT;
    public const ERRMODE_WARNING = \PDO::ERRMODE_WARNING;
    public const ERRMODE_EXCEPTION = \PDO::ERRMODE_EXCEPTION;

    public const CASE_NATURAL = \PDO::CASE_NATURAL;
    public const CASE_LOWER = \PDO::CASE_LOWER;
    public const CASE_UPPER = \PDO::CASE_UPPER;

    private bool $isRemote;
    private ?\PDO $localPdo = null;
    private ?WireClient $wire = null;
    /** @var array<int, mixed> */
    private array $attributes = [
        self::ATTR_ERRMODE => self::ERRMODE_EXCEPTION,
        self::ATTR_DEFAULT_FETCH_MODE => self::FETCH_BOTH,
        self::ATTR_CASE => self::CASE_NATURAL,
        self::ATTR_STRINGIFY_FETCHES => false,
        self::ATTR_AUTOCOMMIT => true,
    ];
    /** @var array{0: string, 1: int|null, 2: string|null} */
    private array $lastErrorInfo = ['00000', null, null];

    /**
     * @param array<int|string, mixed>|null $options
     */
    public function __construct(
        string $dsn,
        ?string $username = null,
        ?string $password = null,
        ?array $options = null
    ) {
        $opts = $options ?? [];
        foreach ($opts as $k => $v) {
            if (is_int($k)) {
                $this->attributes[$k] = $v;
            }
        }

        $trimmedDsn = ltrim($dsn);
        if (stripos($trimmedDsn, 'rustsql://') === 0 || stripos($trimmedDsn, 'rustsql:') === 0) {
            $this->isRemote = true;
            $wireOpts = [];
            if (isset($opts[self::ATTR_TIMEOUT])) {
                $wireOpts['timeout'] = $opts[self::ATTR_TIMEOUT];
            }
            if (isset($opts['tls'])) {
                $wireOpts['tls'] = $opts['tls'];
            }
            if (isset($opts['ca_pem'])) {
                $wireOpts['ca_pem'] = $opts['ca_pem'];
            }
            $this->wire = new WireClient($trimmedDsn, $username, $password, $wireOpts);
        } else {
            $this->isRemote = false;
            $lowerDsn = strtolower($trimmedDsn);
            if (str_starts_with($lowerDsn, 'sqlite:') || str_starts_with($lowerDsn, 'sqlite2:')) {
                $localDsn = $trimmedDsn;
            } elseif (
                $trimmedDsn === ':memory:'
                || !str_contains($trimmedDsn, ':')
                || preg_match('/^[A-Za-z]:[\\\\\/]/', $trimmedDsn) === 1
            ) {
                $localDsn = 'sqlite:' . $trimmedDsn;
            } else {
                throw new Exception('Unsupported DSN scheme for local PDO; expected sqlite: or rustsql://');
            }
            $pdoOpts = [];
            foreach ($opts as $k => $v) {
                if (is_int($k)) {
                    $pdoOpts[$k] = $v;
                }
            }
            if (!isset($pdoOpts[\PDO::ATTR_ERRMODE])) {
                $pdoOpts[\PDO::ATTR_ERRMODE] = \PDO::ERRMODE_EXCEPTION;
            }
            $this->localPdo = (PHP_VERSION_ID >= 80400 && class_exists(\Pdo\Sqlite::class))
                ? new \Pdo\Sqlite($localDsn, $username, $password, $pdoOpts)
                : new \PDO($localDsn, $username, $password, $pdoOpts);
        }
    }

    /**
     * @param array<int|string, mixed>|null $options
     */
    public static function connect(
        string $dsn,
        ?string $username = null,
        ?string $password = null,
        ?array $options = null
    ): self {
        return new self($dsn, $username, $password, $options);
    }

    public function isRemote(): bool
    {
        return $this->isRemote;
    }

    /** @internal */
    public function wire(): WireClient
    {
        if ($this->wire === null || $this->wire->isClosed()) {
            throw new Exception('RustSQL connection is closed or not remote');
        }
        return $this->wire;
    }

    private function requireLocalPdo(): \PDO
    {
        if ($this->localPdo === null) {
            throw new Exception('Local PDO connection is closed');
        }
        return $this->localPdo;
    }

    /**
     * @param array<int, mixed> $options
     */
    public function prepare(string $query, array $options = []): PDOStatement|false
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                $stmt = $this->requireLocalPdo()->prepare($query, $options);
                return $stmt === false ? false : new PDOStatement($this, $query, $stmt, null);
            }
            $prep = $this->wire()->prepare($query);
            return new PDOStatement($this, $query, null, $prep['stmtId']);
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): PDOStatement|false
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                $local = $this->requireLocalPdo();
                $stmt = $fetchMode === null
                    ? $local->query($query)
                    : $local->query($query, $fetchMode, ...$fetchModeArgs);
                return $stmt === false ? false : new PDOStatement($this, $query, $stmt, null);
            }
            $res = $this->wire()->query($query, null);
            $stmt = new PDOStatement($this, $query, null, null, $res);
            if ($fetchMode !== null) {
                $stmt->setFetchMode($fetchMode, ...$fetchModeArgs);
            }
            return $stmt;
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function exec(string $statement): int|false
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocalPdo()->exec($statement);
            }
            $res = $this->wire()->query($statement, null);
            return $res['rowsAffected'];
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function beginTransaction(): bool
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocalPdo()->beginTransaction();
            }
            $wire = $this->wire();
            if ($wire->inTransaction) {
                throw new Exception('There is already an active transaction');
            }
            $wire->query('BEGIN', null, 2);
            return true;
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function commit(): bool
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocalPdo()->commit();
            }
            $wire = $this->wire();
            if (!$wire->inTransaction) {
                throw new Exception('There is no active transaction');
            }
            $wire->query('COMMIT', null, 2);
            return true;
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function rollBack(): bool
    {
        try {
            $this->clearError();
            if (!$this->isRemote) {
                return $this->requireLocalPdo()->rollBack();
            }
            $wire = $this->wire();
            if (!$wire->inTransaction) {
                throw new Exception('There is no active transaction');
            }
            try {
                $wire->query('ROLLBACK', null, 2);
            } catch (Exception $e) {
                if (!str_contains(strtolower($e->getMessage()), 'no transaction is active')) {
                    throw $e;
                }
                $wire->clearTxState();
            }
            return true;
        } catch (\Throwable $e) {
            return $this->handleError($e, false);
        }
    }

    public function inTransaction(): bool
    {
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->inTransaction();
        }
        return $this->wire()->inTransaction;
    }

    public function lastInsertId(?string $name = null): string|false
    {
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->lastInsertId($name);
        }
        return (string)$this->wire()->lastInsertRowid;
    }

    public function quote(string $string, int $type = self::PARAM_STR): string|false
    {
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->quote($string, $type);
        }
        $this->wire();
        if ($type === self::PARAM_NULL) {
            return 'NULL';
        }
        if ($type === self::PARAM_BOOL) {
            return $string !== '' && $string !== '0' ? '1' : '0';
        }
        if ($type === self::PARAM_INT) {
            return (string)(int)$string;
        }
        // Match native pdo_sqlite C-string NUL handling so NUL bytes cannot hide SQL suffixes
        $nul = strpos($string, "\0");
        if ($nul !== false) {
            $string = substr($string, 0, $nul);
        }
        return "'" . str_replace("'", "''", $string) . "'";
    }

    public function errorCode(): ?string
    {
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->errorCode();
        }
        return $this->lastErrorInfo[0];
    }

    /**
     * @return array{0: string, 1: int|null, 2: string|null}
     */
    public function errorInfo(): array
    {
        if (!$this->isRemote) {
            /** @var array{0: string, 1: int|null, 2: string|null} */
            return $this->requireLocalPdo()->errorInfo();
        }
        return $this->lastErrorInfo;
    }

    public function getAttribute(int $attribute): mixed
    {
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->getAttribute($attribute);
        }
        return match ($attribute) {
            self::ATTR_DRIVER_NAME => 'rustsql',
            self::ATTR_SERVER_VERSION => '0.1.0',
            self::ATTR_CLIENT_VERSION => 'rustsql-php/0.1.0',
            self::ATTR_CONNECTION_STATUS => $this->wire && !$this->wire->isClosed() ? 'connected' : 'closed',
            default => $this->attributes[$attribute] ?? null,
        };
    }

    public function setAttribute(int $attribute, mixed $value): bool
    {
        $this->attributes[$attribute] = $value;
        if (!$this->isRemote) {
            return $this->requireLocalPdo()->setAttribute($attribute, $value);
        }
        return true;
    }

    /**
     * @return array<int, string>
     */
    public static function getAvailableDrivers(): array
    {
        $drivers = class_exists(\PDO::class) ? \PDO::getAvailableDrivers() : [];
        if (!in_array('rustsql', $drivers, true)) {
            $drivers[] = 'rustsql';
        }
        return $drivers;
    }

    // --- Extended RustSQL helpers ---

    public function ping(): bool
    {
        if (!$this->isRemote) {
            $this->requireLocalPdo()->query('SELECT 1');
            return true;
        }
        $this->wire()->ping();
        return true;
    }

    public function useDatabase(string $database): void
    {
        if (!$this->isRemote) {
            throw new Exception('useDatabase() is only supported for remote rustsql:// connections');
        }
        $this->wire()->useDatabase($database);
    }

    public function serialize(): string
    {
        if (!$this->isRemote) {
            throw new Exception('serialize() in local PDO mode requires RustSql\\SQLite3 or a file-backed DB');
        }
        return $this->wire()->dumpDatabase();
    }

    public function backup(string $destPath): int
    {
        if (!$this->isRemote) {
            $local = $this->requireLocalPdo();
            $tmpPath = $destPath . '.rustsql.' . getmypid() . '.' . bin2hex(random_bytes(8)) . '.tmp';
            $escaped = str_replace("'", "''", $tmpPath);
            $moved = false;
            try {
                $local->exec("VACUUM INTO '{$escaped}'");
                $sz = @filesize($tmpPath);
                if ($sz === false) {
                    throw new Exception("Failed reading temporary backup file: {$tmpPath}");
                }
                if (!@rename($tmpPath, $destPath)) {
                    throw new Exception("Failed moving local backup file into place: {$destPath}");
                }
                $moved = true;
                return $sz;
            } finally {
                if (!$moved) {
                    @unlink($tmpPath);
                }
            }
        }
        return $this->wire()->backup($destPath);
    }

    public function lastEngine(): string
    {
        return $this->isRemote && $this->wire !== null ? $this->wire->lastEngine : 'SQLITE';
    }

    public function lastElapsedUs(): int
    {
        return $this->isRemote && $this->wire !== null ? $this->wire->lastElapsedUs : 0;
    }

    public function close(): void
    {
        if ($this->wire !== null) {
            $this->wire->close();
        }
        $this->localPdo = null;
    }

    // --- Local-only SQLite UDF hooks (delegated natively in local mode, explicit error remotely) ---

    public function sqliteCreateFunction(string $functionName, callable $callback, int $numArgs = -1, int $flags = 0): bool
    {
        if (!$this->isRemote && $this->localPdo !== null) {
            if (PHP_VERSION_ID >= 80400 && $this->localPdo instanceof \Pdo\Sqlite) {
                return $this->localPdo->createFunction($functionName, $callback, $numArgs, $flags);
            }
            return $this->localPdo->sqliteCreateFunction($functionName, $callback, $numArgs, $flags);
        }
        throw new Exception("sqliteCreateFunction('{$functionName}') requires local SQLite; in-process PHP callbacks cannot run on a remote RustSQL server");
    }

    public function sqliteCreateAggregate(string $functionName, callable $stepFunc, callable $finalizeFunc, int $numArgs = -1): bool
    {
        if (!$this->isRemote && $this->localPdo !== null) {
            if (PHP_VERSION_ID >= 80400 && $this->localPdo instanceof \Pdo\Sqlite) {
                return $this->localPdo->createAggregate($functionName, $stepFunc, $finalizeFunc, $numArgs);
            }
            return $this->localPdo->sqliteCreateAggregate($functionName, $stepFunc, $finalizeFunc, $numArgs);
        }
        throw new Exception("sqliteCreateAggregate('{$functionName}') requires local SQLite");
    }

    public function sqliteCreateCollation(string $name, callable $callback): bool
    {
        if (!$this->isRemote && $this->localPdo !== null) {
            if (PHP_VERSION_ID >= 80400 && $this->localPdo instanceof \Pdo\Sqlite) {
                return $this->localPdo->createCollation($name, $callback);
            }
            return $this->localPdo->sqliteCreateCollation($name, $callback);
        }
        throw new Exception("sqliteCreateCollation('{$name}') requires local SQLite");
    }

    /** @internal */
    public function clearError(): void
    {
        $this->lastErrorInfo = ['00000', null, null];
    }

    /**
     * @template T
     * @param T $fallback
     * @return T
     * @internal
     */
    public function handleError(\Throwable $e, mixed $fallback): mixed
    {
        if ($e instanceof Exception) {
            $this->lastErrorInfo = [$e->errorInfo[0] ?? 'HY000', $e->sqliteCode ?: $e->rustsqlCode, $e->getMessage()];
        } elseif ($e instanceof \PDOException) {
            $this->lastErrorInfo = [
                (string)($e->errorInfo[0] ?? 'HY000'),
                isset($e->errorInfo[1]) ? (int)$e->errorInfo[1] : null,
                (string)($e->errorInfo[2] ?? $e->getMessage()),
            ];
        } else {
            $this->lastErrorInfo = ['HY000', 1, $e->getMessage()];
        }

        $mode = $this->attributes[self::ATTR_ERRMODE] ?? self::ERRMODE_EXCEPTION;
        if ($mode === self::ERRMODE_EXCEPTION) {
            throw $e;
        }
        if ($mode === self::ERRMODE_WARNING) {
            trigger_error($e->getMessage(), E_USER_WARNING);
        }
        return $fallback;
    }
}
