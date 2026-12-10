<?php

declare(strict_types=1);

namespace RustSql;

/**
 * RustSQL exception extending \PDOException so existing `catch (\PDOException $e)`
 * blocks continue to catch both local SQLite and remote RustSQL errors seamlessly.
 */
class Exception extends \PDOException
{
    public int $rustsqlCode;
    public int $sqliteCode;

    public function __construct(
        string $message = '',
        int $rustsqlCode = 0,
        int $sqliteCode = 0,
        ?\Throwable $previous = null
    ) {
        $sqlState = self::mapSqlState($sqliteCode, $rustsqlCode);
        parent::__construct($message, $sqliteCode !== 0 ? $sqliteCode : $rustsqlCode, $previous);
        $this->code = $sqlState;
        $this->rustsqlCode = $rustsqlCode;
        $this->sqliteCode = $sqliteCode;
        $this->errorInfo = [$sqlState, $sqliteCode !== 0 ? $sqliteCode : $rustsqlCode, $message];
    }

    private static function mapSqlState(int $sqliteCode, int $rustsqlCode): string
    {
        $base = $sqliteCode & 0xFF;
        if ($base === 19) {
            return '23000'; // SQLITE_CONSTRAINT
        }
        if ($rustsqlCode === 1004) {
            return '28000'; // Auth failed
        }
        if ($base === 1) {
            return 'HY000';
        }
        return 'HY000';
    }
}
