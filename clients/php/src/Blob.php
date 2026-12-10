<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Marks a PHP byte string as SQLite BLOB when binding parameters over the native wire protocol.
 */
final class Blob
{
    public string $data;

    public function __construct(string $data)
    {
        $this->data = $data;
    }

    public function __toString(): string
    {
        return $this->data;
    }
}
