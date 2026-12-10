<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Dual-mode drop-in replacement for PHP's \SQLite3Result.
 */
class SQLite3Result
{
    private ?\SQLite3Result $local;
    /** @var array<int, array{name: string, declType: string}> */
    private array $columns = [];
    /** @var array<int, array<int, mixed>> */
    private array $rows = [];
    /** @var array<int, array<int, int>> */
    private array $rowTypes = [];
    private int $cursor = 0;

    /**
     * @param array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, rowTypes?: array<int, array<int, int>>}|null $remoteResult
     */
    public function __construct(?\SQLite3Result $local, ?array $remoteResult)
    {
        $this->local = $local;
        if ($remoteResult !== null) {
            $this->columns = $remoteResult['columns'];
            $this->rows = $remoteResult['rows'];
            $this->rowTypes = $remoteResult['rowTypes'] ?? [];
        }
    }

    /**
     * @return array<int|string, mixed>|false
     */
    public function fetchArray(int $mode = SQLite3::BOTH): array|false
    {
        if ($this->local !== null) {
            return $this->local->fetchArray($mode);
        }
        if ($this->cursor >= count($this->rows)) {
            return false;
        }
        $raw = $this->rows[$this->cursor++];
        if ($mode === SQLite3::NUM) {
            return $raw;
        }
        $out = [];
        foreach ($this->columns as $i => $col) {
            $val = $raw[$i] ?? null;
            if ($mode === SQLite3::ASSOC || $mode === SQLite3::BOTH) {
                $out[$col['name']] = $val;
            }
            if ($mode === SQLite3::BOTH) {
                $out[$i] = $val;
            }
        }
        return $out;
    }

    public function numColumns(): int
    {
        return $this->local !== null ? $this->local->numColumns() : count($this->columns);
    }

    public function columnName(int $column): string|false
    {
        if ($this->local !== null) {
            return $this->local->columnName($column);
        }
        return $this->columns[$column]['name'] ?? false;
    }

    public function columnType(int $column): int|false
    {
        if ($this->local !== null) {
            return $this->local->columnType($column);
        }
        if (!isset($this->columns[$column])) {
            return false;
        }
        $idx = max(0, $this->cursor - 1);
        if (isset($this->rowTypes[$idx][$column])) {
            return match ($this->rowTypes[$idx][$column]) {
                0 => SQLite3::NULL,
                1 => SQLite3::INTEGER,
                2 => SQLite3::FLOAT,
                4 => SQLite3::BLOB,
                default => SQLite3::TEXT,
            };
        }
        $val = $this->rows[$idx][$column] ?? null;
        if ($val === null) {
            return SQLite3::NULL;
        }
        if (is_int($val)) {
            return SQLite3::INTEGER;
        }
        if (is_float($val)) {
            return SQLite3::FLOAT;
        }
        return SQLite3::TEXT;
    }

    public function reset(): bool
    {
        if ($this->local !== null) {
            return $this->local->reset();
        }
        $this->cursor = 0;
        return true;
    }

    public function finalize(): bool
    {
        if ($this->local !== null) {
            return $this->local->finalize();
        }
        $this->columns = [];
        $this->rows = [];
        $this->rowTypes = [];
        $this->cursor = 0;
        return true;
    }
}
