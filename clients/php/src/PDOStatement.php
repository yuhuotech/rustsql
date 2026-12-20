<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Full drop-in replacement for \PDOStatement supporting positional & named params,
 * all common fetch modes (ASSOC/NUM/BOTH/OBJ/COLUMN/KEY_PAIR/CLASS/FUNC/BOUND), and foreach iteration.
 *
 * @implements \IteratorAggregate<int, mixed>
 */
class PDOStatement implements \IteratorAggregate
{
    public string $queryString;
    private PDO $pdo;
    private ?\PDOStatement $localStmt;
    private ?int $remoteStmtId;
    private bool $closed = false;

    /** @var array<int|string, mixed> */
    private array $boundValues = [];
    /** @var array<int|string, array{ref: mixed, type: int}> */
    private array $boundParams = [];
    /** @var array<int|string, array{ref: mixed, type: int}> */
    private array $boundColumns = [];

    /** @var array<int, array{name: string, declType: string}> */
    private array $columns = [];
    /** @var array<int, array<int, mixed>> */
    private array $rows = [];
    private int $cursor = 0;
    private int $rowCount = 0;
    private string $lastEngine = 'SQLITE';
    private int $lastElapsedUs = 0;

    private int $fetchMode = PDO::FETCH_DEFAULT;
    /** @var array<int, mixed> */
    private array $fetchArgs = [];
    /** @var array{0: string, 1: int|null, 2: string|null} */
    private array $lastErrorInfo = ['00000', null, null];

    /**
     * @param array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}|null $initialResult
     */
    public function __construct(
        PDO $pdo,
        string $queryString,
        ?\PDOStatement $localStmt,
        ?int $remoteStmtId,
        ?array $initialResult = null
    ) {
        $this->pdo = $pdo;
        $this->queryString = $queryString;
        $this->localStmt = $localStmt;
        $this->remoteStmtId = $remoteStmtId;
        if ($initialResult !== null) {
            $this->applyRemoteResult($initialResult);
        }
    }

    public function __destruct()
    {
        if (!$this->closed && $this->remoteStmtId !== null && $this->pdo->isRemote()) {
            try {
                $this->pdo->wire()->closePrepared($this->remoteStmtId);
            } catch (\Throwable) {
            }
            $this->closed = true;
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

    public function bindValue(string|int $param, mixed $value, int $type = PDO::PARAM_STR): bool
    {
        if ($this->localStmt !== null) {
            self::unsetNamedVariants($this->localBoundParams, $param);
            if ($value instanceof Blob) {
                return $this->localStmt->bindValue($param, $value->data, \PDO::PARAM_LOB);
            }
            return $this->localStmt->bindValue($param, $value, $type);
        }
        self::unsetNamedVariants($this->boundParams, $param);
        self::unsetNamedVariants($this->boundValues, $param);
        $this->boundValues[$param] = self::coerceParam($value, $type);
        return true;
    }

    public function bindParam(
        string|int $param,
        mixed &$var,
        int $type = PDO::PARAM_STR,
        int $maxLength = 0,
        mixed $driverOptions = null
    ): bool {
        if ($this->localStmt !== null) {
            self::unsetNamedVariants($this->localBoundParams, $param);
            // Defer local binding to execute() so mutating `$var` to a RustSql\Blob after bindParam()
            // still binds as \PDO::PARAM_LOB cleanly.
            $this->localBoundParams[$param] = ['ref' => &$var, 'type' => $type];
            return true;
        }
        self::unsetNamedVariants($this->boundValues, $param);
        self::unsetNamedVariants($this->boundParams, $param);
        $this->boundParams[$param] = ['ref' => &$var, 'type' => $type];
        return true;
    }

    public function bindColumn(
        string|int $column,
        mixed &$var,
        int $type = PDO::PARAM_STR,
        int $maxLength = 0,
        mixed $driverOptions = null
    ): bool {
        if ($this->localStmt !== null) {
            return $this->localStmt->bindColumn($column, $var, $type, $maxLength, $driverOptions);
        }
        $this->boundColumns[$column] = ['ref' => &$var, 'type' => $type];
        return true;
    }

    /**
     * @param array<int|string, mixed>|null $params
     */
    public function execute(?array $params = null): bool
    {
        try {
            $this->lastErrorInfo = ['00000', null, null];
            if ($this->localStmt !== null) {
                if ($params !== null) {
                    $hasBlob = false;
                    foreach ($params as $v) {
                        if ($v instanceof Blob) {
                            $hasBlob = true;
                            break;
                        }
                    }
                    if (!$hasBlob) {
                        return $this->localStmt->execute($params);
                    }
                    // Bind explicitly when Blob values are present so local pdo_sqlite binds PARAM_LOB instead of TEXT.
                    $isList = array_is_list($params);
                    foreach ($params as $k => $v) {
                        $bindKey = $isList ? ((int)$k + 1) : $k;
                        if ($v instanceof Blob) {
                            $this->localStmt->bindValue($bindKey, $v->data, \PDO::PARAM_LOB);
                        } elseif ($v === null) {
                            $this->localStmt->bindValue($bindKey, null, \PDO::PARAM_NULL);
                        } else {
                            $this->localStmt->bindValue($bindKey, $v, \PDO::PARAM_STR);
                        }
                    }
                    return $this->localStmt->execute();
                }
                foreach ($this->localBoundParams as $k => $entry) {
                    $val = $entry['ref'];
                    if ($val instanceof Blob) {
                        $this->localStmt->bindValue($k, $val->data, \PDO::PARAM_LOB);
                    } elseif ($val === null) {
                        $this->localStmt->bindValue($k, null, \PDO::PARAM_NULL);
                    } else {
                        $this->localStmt->bindValue($k, $val, $entry['type']);
                    }
                }
                return $this->localStmt->execute();
            }

            // Clear stale result set before re-executing so failures never leave previous rows
            $this->columns = [];
            $this->rows = [];
            $this->cursor = 0;
            $this->rowCount = 0;

            if ($params !== null) {
                $finalParams = WireClient::normalizeParams($params);
            } else {
                $merged = $this->boundValues;
                foreach ($this->boundParams as $k => $entry) {
                    $merged[$k] = self::coerceParam($entry['ref'], $entry['type']);
                }
                $finalParams = WireClient::normalizeParams($merged);
            }

            $wire = $this->pdo->wire();
            $res = $this->remoteStmtId !== null
                ? $wire->executePrepared($this->remoteStmtId, $finalParams, null, $this->queryString)
                : $wire->query($this->queryString, $finalParams);
            $this->applyRemoteResult($res);
            return true;
        } catch (\Throwable $e) {
            $this->lastErrorInfo = $e instanceof Exception
                ? [$e->errorInfo[0] ?? 'HY000', $e->sqliteCode ?: $e->rustsqlCode, $e->getMessage()]
                : ['HY000', 1, $e->getMessage()];
            return $this->pdo->handleError($e, false);
        }
    }

    public function setFetchMode(int $mode, mixed ...$args): bool
    {
        $this->fetchMode = $mode;
        $this->fetchArgs = $args;
        if ($this->localStmt !== null) {
            return $this->localStmt->setFetchMode($mode, ...$args);
        }
        return true;
    }

    public function fetch(int $mode = PDO::FETCH_DEFAULT, int $cursorOrientation = 0, int $cursorOffset = 0): mixed
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->fetch($mode, $cursorOrientation, $cursorOffset);
        }
        if ($this->cursor >= count($this->rows)) {
            return false;
        }
        $raw = $this->rows[$this->cursor++];
        $this->applyBoundColumns($raw);
        $effectiveMode = $mode !== PDO::FETCH_DEFAULT
            ? $mode
            : ($this->fetchMode !== PDO::FETCH_DEFAULT
                ? $this->fetchMode
                : (int)$this->pdo->getAttribute(PDO::ATTR_DEFAULT_FETCH_MODE));
        return $this->formatRow($raw, $effectiveMode, $this->fetchArgs);
    }

    /**
     * @return array<int|string, mixed>
     */
    public function fetchAll(int $mode = PDO::FETCH_DEFAULT, mixed ...$args): array
    {
        if ($this->localStmt !== null) {
            return $mode === PDO::FETCH_DEFAULT
                ? $this->localStmt->fetchAll()
                : $this->localStmt->fetchAll($mode, ...$args);
        }
        $effectiveMode = $mode !== PDO::FETCH_DEFAULT
            ? $mode
            : ($this->fetchMode !== PDO::FETCH_DEFAULT
                ? $this->fetchMode
                : (int)$this->pdo->getAttribute(PDO::ATTR_DEFAULT_FETCH_MODE));
        $effectiveArgs = $args !== [] ? $args : $this->fetchArgs;

        $out = [];
        $tailColumns = array_slice($this->columns, 1);
        $baseStyle = $effectiveMode & 0xFFFF;
        while ($this->cursor < count($this->rows)) {
            $raw = $this->rows[$this->cursor++];
            $this->applyBoundColumns($raw);
            if ($baseStyle === PDO::FETCH_KEY_PAIR) {
                $key = self::normalizeArrayKey($raw[0] ?? null);
                $val = $raw[1] ?? null;
                if ($val !== null && !is_string($val) && (bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES)) {
                    $val = (string)$val;
                }
                $out[$key] = $val;
            } elseif (($effectiveMode & PDO::FETCH_UNIQUE) === PDO::FETCH_UNIQUE) {
                // Must check FETCH_UNIQUE (0x30000) before FETCH_GROUP (0x10000) since 0x30000 & 0x10000 !== 0
                $key = self::normalizeArrayKey($raw[0] ?? null);
                $subMode = $effectiveMode & ~PDO::FETCH_UNIQUE;
                $subStyle = $subMode & 0xFFFF;
                $rest = array_slice($raw, 1);
                if ($subStyle === PDO::FETCH_COLUMN) {
                    $colIdx = isset($effectiveArgs[0]) ? (int)$effectiveArgs[0] : 1;
                    $val = $raw[$colIdx] ?? null;
                    if ($val !== null && !is_string($val) && (bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES)) {
                        $val = (string)$val;
                    }
                    $out[$key] = $val;
                } else {
                    $out[$key] = $this->formatRow($rest, $subMode ?: PDO::FETCH_BOTH, $effectiveArgs, $tailColumns);
                }
            } elseif (($effectiveMode & PDO::FETCH_GROUP) === PDO::FETCH_GROUP) {
                $key = self::normalizeArrayKey($raw[0] ?? null);
                $subMode = $effectiveMode & ~PDO::FETCH_GROUP;
                $subStyle = $subMode & 0xFFFF;
                $rest = array_slice($raw, 1);
                if ($subStyle === PDO::FETCH_COLUMN) {
                    $colIdx = isset($effectiveArgs[0]) ? (int)$effectiveArgs[0] : 1;
                    $val = $raw[$colIdx] ?? null;
                    if ($val !== null && !is_string($val) && (bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES)) {
                        $val = (string)$val;
                    }
                    $out[$key][] = $val;
                } else {
                    $out[$key][] = $this->formatRow($rest, $subMode ?: PDO::FETCH_BOTH, $effectiveArgs, $tailColumns);
                }
            } else {
                $out[] = $this->formatRow($raw, $effectiveMode, $effectiveArgs);
            }
        }
        return $out;
    }

    private static function normalizeArrayKey(mixed $key): int|string
    {
        if ($key === null) {
            return '';
        }
        if (is_int($key) || is_string($key)) {
            return $key;
        }
        if (is_bool($key)) {
            return $key ? 1 : 0;
        }
        return (string)$key;
    }

    public function fetchColumn(int $column = 0): mixed
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->fetchColumn($column);
        }
        if ($this->cursor >= count($this->rows)) {
            return false;
        }
        $raw = $this->rows[$this->cursor++];
        if (!array_key_exists($column, $raw)) {
            return false;
        }
        $val = $raw[$column];
        if ($val !== null && !is_string($val) && (bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES)) {
            return (string)$val;
        }
        return $val;
    }

    /**
     * @param array<int, mixed> $constructorArgs
     */
    public function fetchObject(?string $class = 'stdClass', array $constructorArgs = []): object|false
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->fetchObject($class, $constructorArgs);
        }
        if ($this->cursor >= count($this->rows)) {
            return false;
        }
        $raw = $this->rows[$this->cursor++];
        $this->applyBoundColumns($raw);
        if ((bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES)) {
            foreach ($raw as $i => $v) {
                if ($v !== null && !is_string($v)) {
                    $raw[$i] = (string)$v;
                }
            }
        }
        return $this->buildObject($raw, $class ?? 'stdClass', $constructorArgs, null, false);
    }

    public function rowCount(): int
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->rowCount();
        }
        return $this->rowCount;
    }

    public function columnCount(): int
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->columnCount();
        }
        return count($this->columns);
    }

    /**
     * @return array<string, mixed>|false
     */
    public function getColumnMeta(int $column): array|false
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->getColumnMeta($column);
        }
        if (!isset($this->columns[$column])) {
            return false;
        }
        $c = $this->columns[$column];
        return [
            'name' => $c['name'],
            'native_type' => $c['declType'] !== '' ? strtoupper($c['declType']) : 'TEXT',
            'sqlite:decl_type' => $c['declType'],
            'len' => -1,
            'precision' => 0,
            'pdo_type' => PDO::PARAM_STR,
        ];
    }

    public function closeCursor(): bool
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->closeCursor();
        }
        $this->rows = [];
        $this->cursor = 0;
        return true;
    }

    public function nextRowset(): bool
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->nextRowset();
        }
        return false;
    }

    public function errorCode(): ?string
    {
        return $this->localStmt !== null ? $this->localStmt->errorCode() : $this->lastErrorInfo[0];
    }

    /**
     * @return array{0: string, 1: int|null, 2: string|null}
     */
    public function errorInfo(): array
    {
        if ($this->localStmt !== null) {
            /** @var array{0: string, 1: int|null, 2: string|null} */
            return $this->localStmt->errorInfo();
        }
        return $this->lastErrorInfo;
    }

    public function getAttribute(int $name): mixed
    {
        return $this->localStmt !== null ? $this->localStmt->getAttribute($name) : null;
    }

    public function setAttribute(int $attribute, mixed $value): bool
    {
        return $this->localStmt !== null ? $this->localStmt->setAttribute($attribute, $value) : true;
    }

    public function debugDumpParams(): ?bool
    {
        if ($this->localStmt !== null) {
            return $this->localStmt->debugDumpParams();
        }
        echo "SQL: [" . strlen($this->queryString) . "] {$this->queryString}\n";
        echo "Params: " . count($this->boundValues) . "\n";
        return null;
    }

    public function lastEngine(): string
    {
        return $this->lastEngine;
    }

    public function lastElapsedUs(): int
    {
        return $this->lastElapsedUs;
    }

    public function getIterator(): \Traversable
    {
        while (($row = $this->fetch()) !== false) {
            yield $row;
        }
    }

    /**
     * @param array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int} $res
     */
    private function applyRemoteResult(array $res): void
    {
        $this->columns = $res['columns'];
        $this->rows = $res['rows'];
        $this->cursor = 0;
        $this->rowCount = $res['hasResultSet'] ? count($res['rows']) : $res['rowsAffected'];
        $this->lastEngine = $res['engine'];
        $this->lastElapsedUs = $res['elapsedUs'];
    }

    /**
     * @param array<int, mixed> $raw
     */
    private function applyBoundColumns(array $raw): void
    {
        $caseMode = (int)$this->pdo->getAttribute(PDO::ATTR_CASE);
        foreach ($this->boundColumns as $col => &$entry) {
            $found = false;
            $val = null;
            if (is_int($col)) {
                $found = array_key_exists($col - 1, $raw);
                $val = $raw[$col - 1] ?? null;
            } else {
                foreach ($this->columns as $idx => $meta) {
                    if ($meta['name'] === $col || $this->applyCase($meta['name'], $caseMode) === $col) {
                        $found = true;
                        $val = $raw[$idx] ?? null;
                        break;
                    }
                }
            }
            if ($found) {
                $entry['ref'] = self::coerceBoundColumn($val, $entry['type']);
            }
        }
        unset($entry);
    }

    private static function coerceBoundColumn(mixed $val, int $type): mixed
    {
        if ($val === null || $type === PDO::PARAM_NULL) {
            return null;
        }
        if ($type === PDO::PARAM_INT) {
            return (int)$val;
        }
        if ($type === PDO::PARAM_BOOL) {
            return (bool)$val;
        }
        if ($type === PDO::PARAM_STR) {
            return (string)$val;
        }
        return $val;
    }

    /**
     * @param array<int, mixed> $raw
     * @param array<int, mixed> $args
     * @param array<int, array{name: string, declType: string}>|null $colsOverride
     */
    private function formatRow(array $raw, int $mode, array $args, ?array $colsOverride = null): mixed
    {
        $cols = $colsOverride ?? $this->columns;
        $caseMode = (int)$this->pdo->getAttribute(PDO::ATTR_CASE);
        $stringify = (bool)$this->pdo->getAttribute(PDO::ATTR_STRINGIFY_FETCHES);
        if ($stringify) {
            foreach ($raw as $i => $v) {
                if ($v !== null && !is_string($v)) {
                    $raw[$i] = (string)$v;
                }
            }
        }

        $baseStyle = $mode & 0xFFFF;
        if ($baseStyle === 0) {
            $baseStyle = PDO::FETCH_BOTH;
        }

        if ($baseStyle === PDO::FETCH_NUM) {
            return $raw;
        }
        if ($baseStyle === PDO::FETCH_COLUMN) {
            $colIdx = isset($args[0]) ? (int)$args[0] : 0;
            return $raw[$colIdx] ?? null;
        }
        if ($baseStyle === PDO::FETCH_FUNC && isset($args[0]) && is_callable($args[0])) {
            return ($args[0])(...$raw);
        }
        if ($baseStyle === PDO::FETCH_OBJ || $baseStyle === PDO::FETCH_LAZY) {
            return $this->buildObject($raw, 'stdClass', [], $cols, false);
        }
        if ($baseStyle === PDO::FETCH_CLASS) {
            $propsLate = ($mode & PDO::FETCH_PROPS_LATE) !== 0;
            if (($mode & PDO::FETCH_CLASSTYPE) !== 0) {
                $cls = isset($raw[0]) && is_string($raw[0]) && $raw[0] !== '' ? $raw[0] : 'stdClass';
                $raw = array_slice($raw, 1);
                $cols = array_slice($cols, 1);
                $ctorArgs = isset($args[0]) && is_array($args[0]) ? $args[0] : [];
            } else {
                $cls = isset($args[0]) && is_string($args[0]) ? $args[0] : 'stdClass';
                $ctorArgs = isset($args[1]) && is_array($args[1]) ? $args[1] : [];
            }
            return $this->buildObject($raw, $cls, $ctorArgs, $cols, $propsLate);
        }
        if ($baseStyle === PDO::FETCH_INTO && isset($args[0]) && is_object($args[0])) {
            $obj = $args[0];
            $ref = new \ReflectionObject($obj);
            foreach ($cols as $i => $col) {
                $name = $this->applyCase($col['name'], $caseMode);
                $this->assignObjectProperty($obj, $ref, $name, $raw[$i] ?? null);
            }
            return $obj;
        }
        if ($baseStyle === PDO::FETCH_BOUND) {
            return true;
        }
        if ($baseStyle === PDO::FETCH_NAMED) {
            $named = [];
            foreach ($cols as $i => $col) {
                $name = $this->applyCase($col['name'], $caseMode);
                $val = $raw[$i] ?? null;
                if (array_key_exists($name, $named)) {
                    if (!is_array($named[$name])) {
                        $named[$name] = [$named[$name]];
                    }
                    $named[$name][] = $val;
                } else {
                    $named[$name] = $val;
                }
            }
            return $named;
        }

        $assoc = [];
        foreach ($cols as $i => $col) {
            $name = $this->applyCase($col['name'], $caseMode);
            $assoc[$name] = $raw[$i] ?? null;
        }
        if ($baseStyle === PDO::FETCH_ASSOC) {
            return $assoc;
        }
        // Default: FETCH_BOTH
        $both = [];
        foreach ($cols as $i => $col) {
            $name = $this->applyCase($col['name'], $caseMode);
            $val = $raw[$i] ?? null;
            $both[$name] = $val;
            $both[$i] = $val;
        }
        return $both;
    }

    private function applyCase(string $name, int $caseMode): string
    {
        if ($caseMode === PDO::CASE_LOWER) {
            return strtolower($name);
        }
        if ($caseMode === PDO::CASE_UPPER) {
            return strtoupper($name);
        }
        return $name;
    }

    private function assignObjectProperty(object $obj, ?\ReflectionClass $ref, string $name, mixed $val): void
    {
        if ($ref !== null && $ref->hasProperty($name)) {
            $prop = $ref->getProperty($name);
            if (!$prop->isPublic() && PHP_VERSION_ID < 80100) {
                $prop->setAccessible(true);
            }
            $prop->setValue($obj, $val);
            return;
        }
        $obj->{$name} = $val;
    }

    /**
     * @param array<int, mixed> $raw
     * @param array<int, mixed> $ctorArgs
     * @param array<int, array{name: string, declType: string}>|null $colsOverride
     */
    private function buildObject(
        array $raw,
        string $class,
        array $ctorArgs,
        ?array $colsOverride = null,
        bool $propsLate = false
    ): object {
        $cols = $colsOverride ?? $this->columns;
        $caseMode = (int)$this->pdo->getAttribute(PDO::ATTR_CASE);
        if ($class === 'stdClass') {
            $obj = new \stdClass();
            foreach ($cols as $i => $col) {
                $name = $this->applyCase($col['name'], $caseMode);
                $obj->{$name} = $raw[$i] ?? null;
            }
            return $obj;
        }
        $ref = new \ReflectionClass($class);
        $ctor = $ref->getConstructor();
        if ($propsLate) {
            $obj = $ctor !== null ? $ref->newInstanceArgs($ctorArgs) : $ref->newInstanceWithoutConstructor();
            foreach ($cols as $i => $col) {
                $name = $this->applyCase($col['name'], $caseMode);
                $this->assignObjectProperty($obj, $ref, $name, $raw[$i] ?? null);
            }
            return $obj;
        }
        // Standard PDO FETCH_CLASS semantics: populate properties BEFORE running __construct()
        $obj = $ref->newInstanceWithoutConstructor();
        foreach ($cols as $i => $col) {
            $name = $this->applyCase($col['name'], $caseMode);
            $this->assignObjectProperty($obj, $ref, $name, $raw[$i] ?? null);
        }
        if ($ctor !== null) {
            $ctor->invokeArgs($obj, $ctorArgs);
        }
        return $obj;
    }

    private static function coerceParam(mixed $value, int $type): mixed
    {
        if ($type === PDO::PARAM_NULL || $value === null) {
            return null;
        }
        if ($type === PDO::PARAM_BOOL) {
            return $value ? 1 : 0;
        }
        if ($type === PDO::PARAM_INT) {
            return (int)$value;
        }
        if ($type === PDO::PARAM_LOB) {
            if (is_resource($value)) {
                $data = stream_get_contents($value);
                return new Blob($data === false ? '' : $data);
            }
            return $value instanceof Blob ? $value : new Blob((string)$value);
        }
        if ($value instanceof Blob) {
            return $value;
        }
        if ($type === PDO::PARAM_STR) {
            return (string)$value;
        }
        return $value;
    }
}
