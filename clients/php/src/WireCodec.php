<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Binary wire codec and parameter normalizer for RustSQL v1 protocol.
 */
final class WireCodec
{
    /**
     * Validate and normalize PDO/SQLite3 parameter arrays: rejects mixed positional & named keys,
     * rejects negative positional indices, and preserves sparse positional gaps as NULL.
     *
     * @param array<int|string, mixed>|null $params
     * @return array<int|string, mixed>|null
     */
    public static function normalizeParams(?array $params): ?array
    {
        if ($params === null || $params === []) {
            return null;
        }
        $hasStringKeys = false;
        $hasIntKeys = false;
        foreach (array_keys($params) as $k) {
            if (is_string($k)) {
                $hasStringKeys = true;
            } else {
                $hasIntKeys = true;
            }
        }
        if ($hasStringKeys && $hasIntKeys) {
            throw new Exception('Cannot mix positional and named parameters');
        }
        if ($hasStringKeys) {
            return $params;
        }
        $keys = array_keys($params);
        $minKey = min($keys);
        $maxKey = max($keys);
        if ($minKey < 0) {
            throw new Exception("Invalid positional parameter index: {$minKey}");
        }
        if ($maxKey > 65535) {
            throw new Exception("Positional parameter index exceeds maximum allowed (65535): {$maxKey}");
        }
        $start = $minKey === 0 ? 0 : 1;
        $dense = [];
        for ($i = $start; $i <= $maxKey; $i++) {
            $dense[] = array_key_exists($i, $params) ? $params[$i] : null;
        }
        return $dense;
    }

    public static function packStr(string $s): string
    {
        return pack('N', strlen($s)) . $s;
    }

    /**
     * @param array<int|string, mixed>|null $params
     */
    public static function packParams(?array $params): string
    {
        $normalized = self::normalizeParams($params);
        if ($normalized === null || $normalized === []) {
            return "\x00";
        }
        $firstKey = array_key_first($normalized);
        if (is_string($firstKey)) {
            $out = "\x02" . pack('N', count($normalized));
            foreach ($normalized as $k => $v) {
                $out .= self::packStr((string)$k) . self::packValue($v);
            }
            return $out;
        }
        $out = "\x01" . pack('N', count($normalized));
        foreach ($normalized as $v) {
            $out .= self::packValue($v);
        }
        return $out;
    }

    public static function packValue(mixed $v): string
    {
        if ($v === null) {
            return "\x00";
        }
        if (is_bool($v)) {
            return "\x01" . pack('J', $v ? 1 : 0);
        }
        if (is_int($v)) {
            return "\x01" . pack('J', $v);
        }
        if (is_float($v)) {
            return "\x02" . pack('E', $v);
        }
        if ($v instanceof Blob) {
            return "\x04" . pack('N', strlen($v->data)) . $v->data;
        }
        return "\x03" . self::packStr((string)$v);
    }

    /**
     * @return array{0: string, 1: int}
     */
    public static function unpackStr(string $buf, int $pos): array
    {
        $bufLen = strlen($buf);
        if ($pos < 0 || $bufLen - $pos < 4) {
            throw new Exception('Truncated string length in wire frame');
        }
        $len = (int)unpack('N', substr($buf, $pos, 4))[1];
        $pos += 4;
        if ($len > $bufLen - $pos) {
            throw new Exception("Truncated string payload in wire frame (need {$len})");
        }
        return [substr($buf, $pos, $len), $pos + $len];
    }

    /**
     * @return array{0: mixed, 1: int, 2: int}
     */
    public static function unpackValue(string $buf, int $pos): array
    {
        $bufLen = strlen($buf);
        if ($pos < 0 || $pos >= $bufLen) {
            throw new Exception('Truncated value tag in wire frame');
        }
        $tag = ord($buf[$pos]);
        $pos++;
        if ($tag === 0) {
            return [null, 0, $pos];
        }
        if ($tag === 1) {
            if ($bufLen - $pos < 8) {
                throw new Exception('Truncated int64 value in wire frame');
            }
            return [(int)unpack('J', substr($buf, $pos, 8))[1], 1, $pos + 8];
        }
        if ($tag === 2) {
            if ($bufLen - $pos < 8) {
                throw new Exception('Truncated float64 value in wire frame');
            }
            return [(float)unpack('E', substr($buf, $pos, 8))[1], 2, $pos + 8];
        }
        if ($tag === 3 || $tag === 4) {
            [$s, $nextPos] = self::unpackStr($buf, $pos);
            return [$s, $tag, $nextPos];
        }
        throw new Exception("Unknown RustSQL value tag: {$tag}");
    }
}
