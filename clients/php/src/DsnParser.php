<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Pure-PHP RustSQL DSN parser and credential redactor.
 */
final class DsnParser
{
    /**
     * @param array<string, mixed> $options
     * @return array{connectHost: string, peerName: string, port: int, endpoints: array<int, array{connectHost: string, peerName: string, port: int}>, user: string, pass: string, db: string, timeoutSec: float, engineHint: int, tlsMode: string, caFile: string}
     */
    public static function parse(string $dsn, ?string $username = null, ?string $password = null, array $options = []): array
    {
        $normalized = trim($dsn);
        if (stripos($normalized, 'rustsql:') === 0 && stripos($normalized, 'rustsql://') !== 0) {
            $normalized = 'rustsql://' . substr($normalized, 8);
        } elseif (stripos($normalized, 'rustsql://') === 0) {
            $normalized = 'rustsql://' . substr($normalized, 10);
        }

        $multiEndpoints = null;
        if (str_starts_with($normalized, 'rustsql://')) {
            $rest = substr($normalized, 10);
            $authEnd = strcspn($rest, '/?#');
            $authority = substr($rest, 0, $authEnd);
            $suffix = substr($rest, $authEnd);
            $atPos = strrpos($authority, '@');
            $userinfo = $atPos === false ? '' : substr($authority, 0, $atPos + 1);
            $hostsPart = $atPos === false ? $authority : substr($authority, $atPos + 1);
            if (str_contains($hostsPart, ',')) {
                $multiEndpoints = [];
                $firstRaw = '';
                foreach (explode(',', $hostsPart) as $rawEp) {
                    $ep = trim($rawEp);
                    if ($ep === '') {
                        throw new Exception('Empty host entry in multi-host RustSQL DSN: ' . self::redactDsn($dsn));
                    }
                    $multiEndpoints[] = self::parseSingleEndpoint($ep, $dsn);
                    if ($firstRaw === '') {
                        $firstRaw = $ep;
                    }
                }
                $normalized = 'rustsql://' . $userinfo . $firstRaw . $suffix;
            }
        }

        $parts = parse_url($normalized);
        if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'rustsql') {
            throw new Exception('Invalid RustSQL DSN: ' . self::redactDsn($dsn));
        }
        if (!isset($parts['host']) || $parts['host'] === '') {
            throw new Exception('Missing host in RustSQL DSN: ' . self::redactDsn($dsn));
        }

        $rawHost = $parts['host'];
        $peerName = (str_starts_with($rawHost, '[') && str_ends_with($rawHost, ']'))
            ? substr($rawHost, 1, -1)
            : $rawHost;
        if ($peerName === '') {
            throw new Exception('Missing host in RustSQL DSN: ' . self::redactDsn($dsn));
        }
        $connectHost = str_contains($peerName, ':') ? "[{$peerName}]" : $peerName;

        // Detect explicit :0 port (parse_url returns port=0 or omits invalid port)
        $port = 6330;
        if (array_key_exists('port', $parts)) {
            $port = (int)$parts['port'];
            if ($port < 1 || $port > 65535) {
                throw new Exception("Invalid RustSQL port: {$port}");
            }
        } else {
            $afterScheme = substr($normalized, 10);
            $slashOrQ = strcspn($afterScheme, '/?#');
            $authority = substr($afterScheme, 0, $slashOrQ);
            $atPos = strrpos($authority, '@');
            $hostPort = $atPos === false ? $authority : substr($authority, $atPos + 1);
            if (preg_match('/(?:\]:|:)(\d+)$/', $hostPort, $pm) === 1) {
                $pVal = (int)$pm[1];
                if ($pVal < 1 || $pVal > 65535) {
                    throw new Exception("Invalid RustSQL port: {$pVal}");
                }
                $port = $pVal;
            }
        }

        $user = ($username !== null && $username !== '')
            ? $username
            : (isset($parts['user']) && $parts['user'] !== '' ? rawurldecode($parts['user']) : 'root');
        $pass = ($password !== null && $password !== '')
            ? $password
            : (isset($parts['pass']) ? rawurldecode($parts['pass']) : '');

        $path = ltrim($parts['path'] ?? '', '/');
        $slashPos = strpos($path, '/');
        $db = rawurldecode($slashPos === false ? $path : substr($path, 0, $slashPos));
        if ($db === '') {
            $db = 'default';
        }

        $query = isset($parts['query']) ? self::parseQuery($parts['query']) : [];

        $timeoutSec = 10.0;
        if (array_key_exists('timeout_ms', $query)) {
            $rawTimeout = trim($query['timeout_ms']);
            if ($rawTimeout === '' || !is_numeric($rawTimeout)) {
                throw new Exception("Invalid RustSQL timeout_ms: {$rawTimeout}");
            }
            $ms = (float)$rawTimeout;
            if (!is_finite($ms) || $ms <= 0.0 || $ms > 2147483647.0) {
                throw new Exception("Invalid RustSQL timeout_ms: {$rawTimeout}");
            }
            $timeoutSec = $ms / 1000.0;
        }
        if (array_key_exists('timeout', $options)) {
            if (!is_numeric($options['timeout'])) {
                throw new Exception('Invalid RustSQL timeout option');
            }
            $secOpt = (float)$options['timeout'];
            if (!is_finite($secOpt) || $secOpt <= 0.0 || $secOpt > 2147483.0) {
                throw new Exception('Invalid RustSQL timeout option');
            }
            $timeoutSec = $secOpt;
        }

        $eng = strtolower($query['engine'] ?? 'auto');
        $engineHint = match ($eng) {
            '', 'auto' => 0,
            'olap' => 1,
            'sqlite' => 2,
            default => throw new Exception("Unsupported RustSQL engine hint: {$eng}"),
        };

        $tlsExplicit = array_key_exists('tls', $options) || array_key_exists('tls', $query);
        $tlsRaw = strtolower((string)($options['tls'] ?? $query['tls'] ?? 'off'));
        $tlsMode = match ($tlsRaw) {
            '', 'off', 'false', '0' => 'off',
            'require', 'on', 'true', '1' => 'require',
            'prefer' => 'prefer',
            'insecure' => 'insecure',
            default => throw new Exception("Unsupported RustSQL tls mode: {$tlsRaw}"),
        };
        $caFile = '';
        if (array_key_exists('ca_pem', $options)) {
            $caFile = (string)$options['ca_pem'];
            if ($caFile === '') {
                throw new Exception('ca_pem option cannot be empty');
            }
        } elseif (array_key_exists('ca_pem', $query)) {
            $caFile = $query['ca_pem'];
            if ($caFile === '') {
                throw new Exception('ca_pem query parameter cannot be empty');
            }
        }
        if ($caFile !== '' && !$tlsExplicit) {
            $tlsMode = 'require';
        }

        $endpoints = ($multiEndpoints !== null && $multiEndpoints !== [])
            ? $multiEndpoints
            : [['connectHost' => $connectHost, 'peerName' => $peerName, 'port' => $port]];

        return [
            'connectHost' => $connectHost,
            'peerName' => $peerName,
            'port' => $port,
            'endpoints' => $endpoints,
            'user' => $user,
            'pass' => $pass,
            'db' => $db,
            'timeoutSec' => $timeoutSec,
            'engineHint' => $engineHint,
            'tlsMode' => $tlsMode,
            'caFile' => $caFile,
        ];
    }

    /**
     * @return array{connectHost: string, peerName: string, port: int}
     */
    private static function parseSingleEndpoint(string $ep, string $rawDsn): array
    {
        $peerName = '';
        $port = 6330;
        if (str_starts_with($ep, '[')) {
            $rbr = strpos($ep, ']');
            if ($rbr === false) {
                throw new Exception('Unclosed IPv6 host in RustSQL DSN: ' . self::redactDsn($rawDsn));
            }
            $peerName = substr($ep, 1, $rbr - 1);
            if ($peerName === '') {
                throw new Exception('Missing IPv6 host in RustSQL DSN: ' . self::redactDsn($rawDsn));
            }
            $rem = substr($ep, $rbr + 1);
            if ($rem !== '') {
                if (!str_starts_with($rem, ':')) {
                    throw new Exception('Invalid IPv6 endpoint in RustSQL DSN: ' . self::redactDsn($rawDsn));
                }
                $pStr = substr($rem, 1);
                if (!ctype_digit($pStr) || (int)$pStr < 1 || (int)$pStr > 65535) {
                    throw new Exception("Invalid RustSQL port: {$pStr}");
                }
                $port = (int)$pStr;
            }
        } else {
            $colon = strrpos($ep, ':');
            if ($colon !== false) {
                $peerName = substr($ep, 0, $colon);
                $pStr = substr($ep, $colon + 1);
                if ($peerName === '' || str_contains($peerName, ':')) {
                    throw new Exception('Invalid host endpoint in RustSQL DSN: ' . self::redactDsn($rawDsn));
                }
                if (!ctype_digit($pStr) || (int)$pStr < 1 || (int)$pStr > 65535) {
                    throw new Exception("Invalid RustSQL port: {$pStr}");
                }
                $port = (int)$pStr;
            } else {
                $peerName = $ep;
            }
        }
        $connectHost = str_contains($peerName, ':') ? "[{$peerName}]" : $peerName;
        return ['connectHost' => $connectHost, 'peerName' => $peerName, 'port' => $port];
    }

    /**
     * Hand-written RFC 3986 query string parser that preserves `+` literally and never turns keys into arrays.
     *
     * @return array<string, string>
     */
    public static function parseQuery(string $rawQuery): array
    {
        $out = [];
        if ($rawQuery === '') {
            return $out;
        }
        foreach (explode('&', $rawQuery) as $pair) {
            if ($pair === '') {
                continue;
            }
            $eq = strpos($pair, '=');
            if ($eq === false) {
                $out[rawurldecode($pair)] = '';
            } else {
                $k = rawurldecode(substr($pair, 0, $eq));
                $v = rawurldecode(substr($pair, $eq + 1));
                $out[$k] = $v;
            }
        }
        return $out;
    }

    public static function redactDsn(string $dsn): string
    {
        $s = trim($dsn);
        if (stripos($s, 'rustsql://') === 0) {
            $authStart = 10;
        } elseif (stripos($s, 'rustsql:') === 0) {
            $authStart = 8;
        } else {
            $schemePos = strpos($s, '://');
            $qPos = strpos($s, '?');
            if ($schemePos !== false && ($qPos === false || $schemePos < $qPos)) {
                $authStart = $schemePos + 3;
            } else {
                return $s;
            }
        }
        $tail = substr($s, $authStart);
        $authEndOffset = strcspn($tail, '/?#');
        $authority = substr($tail, 0, $authEndOffset);
        $atPos = strrpos($authority, '@');
        if ($atPos === false) {
            return $s;
        }
        $userInfo = substr($authority, 0, $atPos);
        $colonPos = strpos($userInfo, ':');
        if ($colonPos === false) {
            return $s;
        }
        return substr($s, 0, $authStart + $colonPos + 1)
            . '***'
            . substr($s, $authStart + $atPos);
    }
}
