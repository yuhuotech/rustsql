<?php

declare(strict_types=1);

namespace RustSql;

/**
 * Pure-PHP native RustSQL v1 binary wire protocol client (TCP + TLS, zero external deps).
 */
final class WireClient
{
    private const PROTO_VERSION = 1;
    private const MAX_PAYLOAD_LEN = 67108864; // 64 MiB
    private const WRITE_CHUNK_SIZE = 65536;
    private const FLAG_COMPRESSED = 0x01;
    private const FLAG_ARROW_IPC = 0x02;
    private const FLAG_MORE = 0x04;

    private const MSG_AUTH_HELLO = 0x01;
    private const MSG_AUTH_CHALLENGE = 0x02;
    private const MSG_AUTH_RESPONSE = 0x03;
    private const MSG_AUTH_OK = 0x04;
    private const MSG_QUERY = 0x10;
    private const MSG_PREPARE = 0x11;
    private const MSG_PREPARE_OK = 0x12;
    private const MSG_EXECUTE = 0x13;
    private const MSG_CLOSE_STMT = 0x14;
    private const MSG_RESULT_HEADER = 0x20;
    private const MSG_ROW_CHUNK = 0x21;
    private const MSG_RESULT_END = 0x22;
    private const MSG_ERROR = 0x30;
    private const MSG_PING = 0x40;
    private const MSG_PONG = 0x41;
    private const MSG_USE_DB = 0x42;
    private const MSG_DUMP_DB = 0x43;
    private const MSG_DUMP_CHUNK = 0x44;

    /** @var resource|null */
    private $socket = null;
    public int $sessionId = 0;
    public string $database = 'default';
    public int $defaultEngineHint = 0;
    public string $lastEngine = 'SQLITE';
    public int $lastElapsedUs = 0;
    public int $lastChanges = 0;
    public int $lastInsertRowid = 0;
    public bool $inTransaction = false;
    private bool $explicitTx = false;
    private int $savepointDepth = 0;
    private bool $closed = false;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(string $dsn, ?string $username = null, ?string $password = null, array $options = [])
    {
        $normalized = trim($dsn);
        if (stripos($normalized, 'rustsql:') === 0 && stripos($normalized, 'rustsql://') !== 0) {
            $normalized = 'rustsql://' . substr($normalized, 8);
        } elseif (stripos($normalized, 'rustsql://') === 0) {
            $normalized = 'rustsql://' . substr($normalized, 10);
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
            // Guard against explicit `:0` where some PHP builds omit or report 0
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
            $rawTimeout = $query['timeout_ms'];
            if ($rawTimeout === '' || !is_numeric($rawTimeout) || (float)$rawTimeout <= 0.0) {
                throw new Exception("Invalid RustSQL timeout_ms: {$rawTimeout}");
            }
            $timeoutSec = ((float)$rawTimeout) / 1000.0;
        }
        if (array_key_exists('timeout', $options)) {
            if (!is_numeric($options['timeout']) || (float)$options['timeout'] <= 0.0) {
                throw new Exception('Invalid RustSQL timeout option');
            }
            $timeoutSec = (float)$options['timeout'];
        }

        $eng = strtolower($query['engine'] ?? 'auto');
        $this->defaultEngineHint = match ($eng) {
            '', 'auto' => 0,
            'olap' => 1,
            'sqlite' => 2,
            default => throw new Exception("Unsupported RustSQL engine hint: {$eng}"),
        };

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
        if ($caFile !== '' && $tlsMode === 'off') {
            $tlsMode = 'require';
        }
        $useTls = $tlsMode !== 'off';
        $preferFallback = $tlsMode === 'prefer';

        $sock = $this->dialSocket($connectHost, $peerName, $port, $timeoutSec, $useTls, $tlsMode === 'insecure', $caFile, $preferFallback);
        stream_set_blocking($sock, true);
        $totalUs = max(1000, (int)round($timeoutSec * 1000000));
        $sec = intdiv($totalUs, 1000000);
        $usec = $totalUs % 1000000;
        stream_set_timeout($sock, $sec, $usec);
        $this->socket = $sock;

        try {
            $this->handshake($user, $pass, $db);
        } catch (\Throwable $e) {
            $this->close();
            throw $e;
        }
    }

    /**
     * @return resource
     */
    private function dialSocket(
        string $connectHost,
        string $peerName,
        int $port,
        float $timeoutSec,
        bool $useTls,
        bool $insecure,
        string $caFile,
        bool $preferFallback
    ) {
        $scheme = $useTls ? 'tls' : 'tcp';
        $contextOpts = [];
        if ($useTls) {
            $verify = !$insecure;
            $cryptoMethod = defined('STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT')
                ? (STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT)
                : STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT;
            $sslOpts = [
                'verify_peer' => $verify,
                'verify_peer_name' => $verify,
                'allow_self_signed' => !$verify,
                'peer_name' => $peerName,
                'crypto_method' => $cryptoMethod,
            ];
            if ($caFile !== '') {
                $sslOpts['cafile'] = $caFile;
            }
            $contextOpts['ssl'] = $sslOpts;
        }
        $ctx = stream_context_create($contextOpts);

        $errno = 0;
        $errstr = '';
        error_clear_last();
        $sock = @stream_socket_client(
            "{$scheme}://{$connectHost}:{$port}",
            $errno,
            $errstr,
            $timeoutSec,
            STREAM_CLIENT_CONNECT,
            $ctx
        );
        if ($sock === false && $useTls && $preferFallback) {
            $errno = 0;
            $errstr = '';
            error_clear_last();
            $sock = @stream_socket_client(
                "tcp://{$connectHost}:{$port}",
                $errno,
                $errstr,
                $timeoutSec,
                STREAM_CLIENT_CONNECT
            );
        }
        if ($sock === false) {
            $lastErr = error_get_last();
            $detail = $errstr !== ''
                ? $errstr
                : (is_array($lastErr) ? (string)($lastErr['message'] ?? 'unknown error') : 'unknown error');
            throw new Exception("RustSQL connect failed ({$errno}): {$detail}");
        }
        return $sock;
    }

    /**
     * Hand-written RFC 3986 query string parser that preserves `+` literally and never turns keys into arrays.
     *
     * @return array<string, string>
     */
    private static function parseQuery(string $rawQuery): array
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
        $schemePos = strpos($dsn, '://');
        if ($schemePos !== false) {
            $authStart = $schemePos + 3;
        } elseif (stripos($dsn, 'rustsql:') === 0) {
            $authStart = 8;
        } else {
            return $dsn;
        }
        $tail = substr($dsn, $authStart);
        $authEndOffset = strcspn($tail, '/?#');
        $authority = substr($tail, 0, $authEndOffset);
        $atPos = strrpos($authority, '@');
        if ($atPos === false) {
            return $dsn;
        }
        $userInfo = substr($authority, 0, $atPos);
        $colonPos = strpos($userInfo, ':');
        if ($colonPos === false) {
            return $dsn;
        }
        return substr($dsn, 0, $authStart + $colonPos + 1)
            . '***'
            . substr($dsn, $authStart + $atPos);
    }

    private function handshake(string $user, string $pass, string $db): void
    {
        // 1. AuthHello (client_caps = 0 -> uncompressed pure stdlib)
        $hello = pack('n', self::PROTO_VERSION)
            . self::packStr($user)
            . self::packStr($db)
            . pack('N', 0);
        $this->writeFrame(self::MSG_AUTH_HELLO, 0, $hello);

        // 2. AuthChallenge
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_AUTH_CHALLENGE || strlen($payload) < 32) {
            throw new Exception(sprintf('Unexpected handshake response 0x%02x', $mt));
        }
        $nonce = substr($payload, 0, 32);

        // 3. AuthResponse = HMAC-SHA256(SHA256(password), nonce)
        $key = hash('sha256', $pass, true);
        $mac = hash_hmac('sha256', $nonce, $key, true);
        $this->writeFrame(self::MSG_AUTH_RESPONSE, 0, $mac);

        // 4. AuthOk
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_AUTH_OK || strlen($payload) < 12) {
            throw new Exception(sprintf('Authentication failed (msg=0x%02x)', $mt), 1004);
        }
        $sid = unpack('J', substr($payload, 0, 8));
        $this->sessionId = (int)$sid[1];
        [$dbName] = self::unpackStr($payload, 8);
        $this->database = $dbName;
    }

    public function isClosed(): bool
    {
        return $this->closed || $this->socket === null;
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        if ($this->socket !== null) {
            @fclose($this->socket);
            $this->socket = null;
        }
    }

    public function ping(): void
    {
        $this->ensureOpen();
        $this->writeFrame(self::MSG_PING, 0, '');
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_PONG) {
            $this->close();
            throw new Exception(sprintf('Unexpected ping reply 0x%02x', $mt));
        }
    }

    public function useDatabase(string $db): void
    {
        $this->ensureOpen();
        $this->writeFrame(self::MSG_USE_DB, 0, self::packStr($db));
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_AUTH_OK || strlen($payload) < 12) {
            $this->close();
            throw new Exception(sprintf('Unexpected UseDb reply 0x%02x', $mt));
        }
        try {
            [$dbName] = self::unpackStr($payload, 8);
        } catch (\Throwable $e) {
            $this->close();
            throw $e;
        }
        $this->database = $dbName;
    }

    /**
     * @param array<int|string, mixed>|null $params
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, rowTypes: array<int, array<int, int>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
     */
    public function query(string $sql, ?array $params = null, ?int $engineHint = null): array
    {
        $this->ensureOpen();
        $hint = $engineHint ?? $this->defaultEngineHint;
        $payload = chr($hint) . self::packStr($sql) . self::packParams($params);
        $this->writeFrame(self::MSG_QUERY, 0, $payload);
        $res = $this->readQueryResult();
        $this->updateTxState($sql);
        return $res;
    }

    /**
     * @return array{stmtId: int, paramCount: int}
     */
    public function prepare(string $sql): array
    {
        $this->ensureOpen();
        $this->writeFrame(self::MSG_PREPARE, 0, self::packStr($sql));
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_PREPARE_OK || strlen($payload) < 8) {
            $this->close();
            throw new Exception(sprintf('Unexpected Prepare reply 0x%02x', $mt));
        }
        $u = unpack('NstmtId/NparamCount', $payload);
        return [
            'stmtId' => (int)$u['stmtId'],
            'paramCount' => (int)$u['paramCount'],
        ];
    }

    /**
     * @param array<int|string, mixed>|null $params
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, rowTypes: array<int, array<int, int>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
     */
    public function executePrepared(int $stmtId, ?array $params = null, ?int $engineHint = null, ?string $sql = null): array
    {
        $this->ensureOpen();
        $hint = $engineHint ?? $this->defaultEngineHint;
        $payload = pack('NC', $stmtId, $hint) . self::packParams($params);
        $this->writeFrame(self::MSG_EXECUTE, 0, $payload);
        $res = $this->readQueryResult();
        if ($sql !== null) {
            $this->updateTxState($sql);
        }
        return $res;
    }

    public function closePrepared(int $stmtId): void
    {
        if ($this->isClosed()) {
            return;
        }
        try {
            $this->writeFrame(self::MSG_CLOSE_STMT, 0, pack('N', $stmtId));
        } catch (\Throwable) {
            $this->close();
        }
    }

    public function dumpDatabase(): string
    {
        $this->ensureOpen();
        $this->writeFrame(self::MSG_DUMP_DB, 0, '');
        $chunks = [];
        while (true) {
            [$mt, $flags, $payload] = $this->readFrame();
            if ($mt === self::MSG_ERROR) {
                $this->throwServerError($payload);
            }
            if ($mt !== self::MSG_DUMP_CHUNK) {
                $this->close();
                throw new Exception(sprintf('Unexpected dump message 0x%02x', $mt));
            }
            $chunks[] = $payload;
            if (($flags & self::FLAG_MORE) === 0) {
                break;
            }
        }
        return implode('', $chunks);
    }

    public function backup(string $destPath): int
    {
        $this->ensureOpen();
        $tmpPath = $destPath . '.rustsql.' . getmypid() . '.' . bin2hex(random_bytes(8)) . '.tmp';
        $fh = @fopen($tmpPath, 'wb');
        if ($fh === false) {
            throw new Exception("Failed opening temporary backup file: {$tmpPath}");
        }
        @chmod($tmpPath, 0600);
        $written = 0;
        $moved = false;
        $streamActive = false;
        try {
            $this->writeFrame(self::MSG_DUMP_DB, 0, '');
            $streamActive = true;
            while (true) {
                [$mt, $flags, $payload] = $this->readFrame();
                if ($mt === self::MSG_ERROR) {
                    $streamActive = false;
                    $this->throwServerError($payload);
                }
                if ($mt !== self::MSG_DUMP_CHUNK) {
                    $streamActive = false;
                    $this->close();
                    throw new Exception(sprintf('Unexpected dump message 0x%02x', $mt));
                }
                if (($flags & self::FLAG_MORE) === 0) {
                    $streamActive = false;
                }
                $len = strlen($payload);
                $off = 0;
                while ($off < $len) {
                    $n = @fwrite($fh, substr($payload, $off, self::WRITE_CHUNK_SIZE));
                    if ($n === false || $n === 0) {
                        throw new Exception("Failed writing backup file: {$destPath}");
                    }
                    $off += $n;
                }
                $written += $len;
                if (!$streamActive) {
                    break;
                }
            }
            if (!@fflush($fh)) {
                throw new Exception("Failed flushing backup file: {$destPath}");
            }
            if (function_exists('fsync')) {
                @fsync($fh);
            }
            if (!@fclose($fh)) {
                $fh = null;
                throw new Exception("Failed closing backup file: {$destPath}");
            }
            $fh = null;
            if (!@rename($tmpPath, $destPath)) {
                throw new Exception("Failed moving backup file into place: {$destPath}");
            }
            $moved = true;
            return $written;
        } finally {
            if ($streamActive) {
                // Unread DumpChunk frames remain on the wire; close connection to prevent stream desync
                $this->close();
            }
            if ($fh !== null) {
                @fclose($fh);
            }
            if (!$moved) {
                @unlink($tmpPath);
            }
        }
    }

    /**
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, rowTypes: array<int, array<int, int>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
     */
    private function readQueryResult(): array
    {
        $columns = [];
        $hasResultSet = false;
        $rows = [];
        $rowTypes = [];

        while (true) {
            [$mt, , $payload] = $this->readFrame();
            $plen = strlen($payload);
            if ($mt === self::MSG_RESULT_HEADER) {
                if ($plen < 5) {
                    $this->close();
                    throw new Exception('Truncated ResultHeader frame');
                }
                $hasResultSet = true;
                $engByte = ord($payload[0]);
                $this->lastEngine = $engByte === 1 ? 'OLAP' : 'SQLITE';
                $colCount = (int)unpack('N', substr($payload, 1, 4))[1];
                if ($colCount * 8 > $plen - 5) {
                    $this->close();
                    throw new Exception("Invalid ResultHeader column count: {$colCount}");
                }
                $pos = 5;
                $columns = [];
                try {
                    for ($i = 0; $i < $colCount; $i++) {
                        [$name, $pos] = self::unpackStr($payload, $pos);
                        [$decl, $pos] = self::unpackStr($payload, $pos);
                        $columns[] = ['name' => $name, 'declType' => $decl];
                    }
                } catch (\Throwable $e) {
                    $this->close();
                    throw $e;
                }
            } elseif ($mt === self::MSG_ROW_CHUNK) {
                if (!$hasResultSet) {
                    $this->close();
                    throw new Exception('Received RowChunk before ResultHeader');
                }
                if ($plen < 8) {
                    $this->close();
                    throw new Exception('Truncated RowChunk frame');
                }
                $hdr = unpack('Nrc/Ncc', substr($payload, 0, 8));
                $rc = (int)$hdr['rc'];
                $cc = (int)$hdr['cc'];
                if ($rc > 0 && ($cc === 0 || $cc !== count($columns) || $rc > intdiv($plen - 8, $cc))) {
                    $this->close();
                    throw new Exception("Invalid RowChunk dimensions: {$rc}x{$cc} (expected cols=" . count($columns) . ')');
                }
                $pos = 8;
                try {
                    for ($r = 0; $r < $rc; $r++) {
                        $row = [];
                        $types = [];
                        for ($c = 0; $c < $cc; $c++) {
                            [$val, $tag, $pos] = self::unpackValue($payload, $pos);
                            $row[] = $val;
                            $types[] = $tag;
                        }
                        $rows[] = $row;
                        $rowTypes[] = $types;
                    }
                } catch (\Throwable $e) {
                    $this->close();
                    throw $e;
                }
            } elseif ($mt === self::MSG_RESULT_END) {
                if ($plen < 33) {
                    $this->close();
                    throw new Exception('Truncated ResultEnd frame');
                }
                $engByte = ord($payload[0]);
                $affected = (int)unpack('J', substr($payload, 1, 8))[1];
                $lastId = (int)unpack('J', substr($payload, 9, 8))[1];
                $elapsedUs = (int)unpack('J', substr($payload, 25, 8))[1];
                $this->lastEngine = $engByte === 1 ? 'OLAP' : 'SQLITE';
                $this->lastElapsedUs = $elapsedUs;
                if (!$hasResultSet) {
                    $this->lastChanges = $affected;
                    $this->lastInsertRowid = $lastId;
                }
                return [
                    'columns' => $columns,
                    'rows' => $rows,
                    'rowTypes' => $rowTypes,
                    'hasResultSet' => $hasResultSet,
                    'rowsAffected' => $affected,
                    'lastInsertRowid' => $lastId,
                    'engine' => $this->lastEngine,
                    'elapsedUs' => $elapsedUs,
                ];
            } elseif ($mt === self::MSG_ERROR) {
                $this->throwServerError($payload);
            } else {
                $this->close();
                throw new Exception(sprintf('Unexpected result message 0x%02x', $mt));
            }
        }
    }

    private function updateTxState(string $sql): void
    {
        foreach (self::splitSqlStatements($sql) as $stmt) {
            $toks = self::leadingSqlTokens($stmt, 3);
            if ($toks === []) {
                continue;
            }
            $kw = $toks[0];
            if ($kw === 'BEGIN') {
                $this->inTransaction = true;
                $this->explicitTx = true;
            } elseif ($kw === 'SAVEPOINT') {
                $this->inTransaction = true;
                $this->savepointDepth++;
            } elseif ($kw === 'RELEASE') {
                if ($this->savepointDepth > 0) {
                    $this->savepointDepth--;
                }
                if (!$this->explicitTx && $this->savepointDepth === 0) {
                    $this->inTransaction = false;
                }
            } elseif ($kw === 'COMMIT' || $kw === 'END') {
                $this->inTransaction = false;
                $this->explicitTx = false;
                $this->savepointDepth = 0;
            } elseif ($kw === 'ROLLBACK') {
                $isTo = (isset($toks[1]) && $toks[1] === 'TO')
                    || (isset($toks[1], $toks[2]) && $toks[1] === 'TRANSACTION' && $toks[2] === 'TO');
                if (!$isTo) {
                    $this->inTransaction = false;
                    $this->explicitTx = false;
                    $this->savepointDepth = 0;
                }
            }
        }
    }

    /**
     * Lexical SQL read-only check covering multi-statement scripts, CTE writes, and read-only PRAGMAs.
     */
    public static function isReadOnlySql(string $sql): bool
    {
        $stmts = self::splitSqlStatements($sql);
        if ($stmts === []) {
            return true;
        }
        $introspectionPragmas = [
            'table_info' => true,
            'table_xinfo' => true,
            'table_list' => true,
            'index_list' => true,
            'index_info' => true,
            'index_xinfo' => true,
            'foreign_key_list' => true,
            'foreign_key_check' => true,
            'database_list' => true,
            'collation_list' => true,
            'function_list' => true,
            'module_list' => true,
            'pragma_list' => true,
            'compile_options' => true,
            'integrity_check' => true,
            'quick_check' => true,
        ];
        foreach ($stmts as $stmt) {
            $toks = self::leadingSqlTokens($stmt, 2);
            if ($toks === []) {
                continue;
            }
            $kw = $toks[0];
            if ($kw === 'SELECT' || $kw === 'VALUES' || $kw === 'EXPLAIN' || $kw === 'SHOW') {
                continue;
            }
            if ($kw === 'WITH') {
                if (self::sqlHasTopLevelWriteKeyword($stmt)) {
                    return false;
                }
                continue;
            }
            if ($kw === 'PRAGMA') {
                $stripped = ltrim(self::stripLeadingComments($stmt));
                $rest = trim((string)preg_replace('/^PRAGMA\b/i', '', $stripped));
                $rest = rtrim($rest, "; \t\n\r\0\x0B");
                if ($rest === '' || str_contains($rest, '=')) {
                    return false;
                }
                $parenPos = strpos($rest, '(');
                $namePart = trim($parenPos === false ? $rest : substr($rest, 0, $parenPos));
                $dotPos = strrpos($namePart, '.');
                $rawName = trim($dotPos === false ? $namePart : substr($namePart, $dotPos + 1), "\"`[]");
                $lower = strtolower($rawName);
                if ($lower === '') {
                    return false;
                }
                if ($parenPos !== false && !isset($introspectionPragmas[$lower])) {
                    return false;
                }
                continue;
            }
            return false;
        }
        return true;
    }

    /**
     * @return array<int, string>
     */
    private static function splitSqlStatements(string $sql): array
    {
        $out = [];
        $n = strlen($sql);
        $start = 0;
        $inSq = false;
        $inDq = false;
        $inBt = false;
        $inBr = false;
        $inLine = false;
        $inBlock = false;
        $sawCreate = false;
        $sawTrigger = false;
        $triggerDepth = 0;
        $caseDepth = 0;

        for ($i = 0; $i < $n; $i++) {
            $ch = $sql[$i];
            if ($inLine) {
                if ($ch === "\n") {
                    $inLine = false;
                }
                continue;
            }
            if ($inBlock) {
                if ($ch === '*' && $i + 1 < $n && $sql[$i + 1] === '/') {
                    $inBlock = false;
                    $i++;
                }
                continue;
            }
            if ($inSq) {
                if ($ch === "'" && $i + 1 < $n && $sql[$i + 1] === "'") {
                    $i++;
                } elseif ($ch === "'") {
                    $inSq = false;
                }
                continue;
            }
            if ($inDq) {
                if ($ch === '"' && $i + 1 < $n && $sql[$i + 1] === '"') {
                    $i++;
                } elseif ($ch === '"') {
                    $inDq = false;
                }
                continue;
            }
            if ($inBt) {
                if ($ch === '`' && $i + 1 < $n && $sql[$i + 1] === '`') {
                    $i++;
                } elseif ($ch === '`') {
                    $inBt = false;
                }
                continue;
            }
            if ($inBr) {
                if ($ch === ']') {
                    $inBr = false;
                }
                continue;
            }
            if ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $inLine = true;
                $i++;
                continue;
            }
            if ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $inBlock = true;
                $i++;
                continue;
            }
            if ($ch === "'") {
                $inSq = true;
                continue;
            }
            if ($ch === '"') {
                $inDq = true;
                continue;
            }
            if ($ch === '`') {
                $inBt = true;
                continue;
            }
            if ($ch === '[') {
                $inBr = true;
                continue;
            }
            if (ctype_alpha($ch) || $ch === '_') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $w = strtoupper(substr($sql, $i, $j - $i));
                if ($triggerDepth === 0) {
                    if (!$sawCreate && $w === 'CREATE') {
                        $sawCreate = true;
                    } elseif ($sawCreate && !$sawTrigger && $w === 'TRIGGER') {
                        $sawTrigger = true;
                    } elseif ($sawTrigger && $w === 'BEGIN') {
                        $triggerDepth = 1;
                    }
                } elseif ($w === 'CASE') {
                    $caseDepth++;
                } elseif ($w === 'END') {
                    if ($caseDepth > 0) {
                        $caseDepth--;
                    } else {
                        $triggerDepth = 0;
                        $sawCreate = false;
                        $sawTrigger = false;
                    }
                }
                $i = $j - 1;
                continue;
            }
            if ($ch === ';' && $triggerDepth === 0) {
                $seg = trim(substr($sql, $start, $i - $start));
                if ($seg !== '') {
                    $out[] = $seg;
                }
                $start = $i + 1;
                $sawCreate = false;
                $sawTrigger = false;
                $caseDepth = 0;
            }
        }
        $tail = trim(substr($sql, $start));
        if ($tail !== '') {
            $out[] = $tail;
        }
        return $out;
    }

    /**
     * @return array<int, string>
     */
    private static function leadingSqlTokens(string $sql, int $maxTokens): array
    {
        $n = strlen($sql);
        $i = 0;
        $out = [];
        while ($i < $n && count($out) < $maxTokens) {
            $ch = $sql[$i];
            if (ctype_space($ch)) {
                $i++;
            } elseif ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                $i = $nl === false ? $n : $nl + 1;
            } elseif ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                $i = $end === false ? $n : $end + 2;
            } elseif (ctype_alpha($ch) || $ch === '_') {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $out[] = strtoupper(substr($sql, $i, $j - $i));
                $i = $j;
            } else {
                break;
            }
        }
        return $out;
    }

    private static function sqlHasTopLevelWriteKeyword(string $sql): bool
    {
        $n = strlen($sql);
        $depth = 0;
        for ($i = 0; $i < $n; $i++) {
            $ch = $sql[$i];
            if ($ch === '-' && $i + 1 < $n && $sql[$i + 1] === '-') {
                $nl = strpos($sql, "\n", $i + 2);
                if ($nl === false) {
                    break;
                }
                $i = $nl;
                continue;
            }
            if ($ch === '/' && $i + 1 < $n && $sql[$i + 1] === '*') {
                $end = strpos($sql, '*/', $i + 2);
                if ($end === false) {
                    break;
                }
                $i = $end + 1;
                continue;
            }
            if ($ch === "'" || $ch === '"' || $ch === '`') {
                $q = $ch;
                $i++;
                while ($i < $n) {
                    if ($sql[$i] === $q) {
                        if ($i + 1 < $n && $sql[$i + 1] === $q) {
                            $i += 2;
                            continue;
                        }
                        break;
                    }
                    $i++;
                }
                continue;
            }
            if ($ch === '[') {
                $end = strpos($sql, ']', $i + 1);
                if ($end === false) {
                    break;
                }
                $i = $end;
                continue;
            }
            if ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth = max(0, $depth - 1);
            } elseif ($depth === 0 && (ctype_alpha($ch) || $ch === '_')) {
                $j = $i + 1;
                while ($j < $n && (ctype_alnum($sql[$j]) || $sql[$j] === '_')) {
                    $j++;
                }
                $tok = strtoupper(substr($sql, $i, $j - $i));
                if (in_array($tok, ['INSERT', 'UPDATE', 'DELETE', 'REPLACE', 'CREATE', 'DROP', 'ALTER', 'ATTACH', 'DETACH', 'VACUUM'], true)) {
                    return true;
                }
                $i = $j - 1;
            }
        }
        return false;
    }

    private static function stripLeadingComments(string $sql): string
    {
        $len = strlen($sql);
        $i = 0;
        while ($i < $len) {
            while ($i < $len && ctype_space($sql[$i])) {
                $i++;
            }
            if ($i + 1 < $len && $sql[$i] === '-' && $sql[$i + 1] === '-') {
                $i += 2;
                while ($i < $len && $sql[$i] !== "\n") {
                    $i++;
                }
            } elseif ($i + 1 < $len && $sql[$i] === '/' && $sql[$i + 1] === '*') {
                $i += 2;
                while ($i + 1 < $len && !($sql[$i] === '*' && $sql[$i + 1] === '/')) {
                    $i++;
                }
                $i = ($i + 1 < $len) ? $i + 2 : $len;
            } else {
                break;
            }
        }
        return substr($sql, $i);
    }

    private function ensureOpen(): void
    {
        if ($this->isClosed()) {
            throw new Exception('RustSQL connection is closed');
        }
    }

    private function writeAll(string $data): void
    {
        $total = strlen($data);
        $sent = 0;
        $zeroRetries = 0;
        while ($sent < $total) {
            $chunk = ($sent === 0 && $total <= self::WRITE_CHUNK_SIZE)
                ? $data
                : substr($data, $sent, self::WRITE_CHUNK_SIZE);
            $n = @fwrite($this->socket, $chunk);
            if ($n === false) {
                $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
                $this->close();
                throw new Exception(!empty($meta['timed_out']) ? 'RustSQL socket write timed out' : 'Failed writing frame to RustSQL server');
            }
            if ($n === 0) {
                $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
                if (!empty($meta['timed_out'])) {
                    $this->close();
                    throw new Exception('RustSQL socket write timed out');
                }
                if (!empty($meta['eof']) || ++$zeroRetries > 16) {
                    $this->close();
                    throw new Exception('Failed writing frame to RustSQL server');
                }
                usleep(1000);
                continue;
            }
            $zeroRetries = 0;
            $sent += $n;
        }
    }

    private function writeFrame(int $msgType, int $flags, string $payload): void
    {
        $payloadLen = strlen($payload);
        if ($payloadLen > self::MAX_PAYLOAD_LEN) {
            throw new Exception("RustSQL outbound frame payload too large: {$payloadLen}");
        }
        // Send header and payload separately to avoid doubling memory on large frames
        $hdr = 'RS' . pack('CCN', $msgType, $flags, $payloadLen);
        $this->writeAll($hdr);
        if ($payloadLen > 0) {
            $this->writeAll($payload);
        }
        @fflush($this->socket);
    }

    /**
     * @return array{0: int, 1: int, 2: string}
     */
    private function readFrame(): array
    {
        $hdr = $this->recvExact(8);
        if ($hdr[0] !== 'R' || $hdr[1] !== 'S') {
            $this->close();
            throw new Exception('Invalid RustSQL frame magic');
        }
        $u = unpack('Cmt/Cflags/Nlen', substr($hdr, 2, 6));
        $flags = (int)$u['flags'];
        if (($flags & (self::FLAG_COMPRESSED | self::FLAG_ARROW_IPC)) !== 0) {
            $this->close();
            throw new Exception(sprintf('Unsupported RustSQL server frame flags: 0x%02x', $flags));
        }
        $len = (int)$u['len'];
        if ($len > self::MAX_PAYLOAD_LEN) {
            $this->close();
            throw new Exception("RustSQL frame payload too large: {$len}");
        }
        $payload = $len > 0 ? $this->recvExact($len) : '';
        return [(int)$u['mt'], $flags, $payload];
    }

    private function recvExact(int $n): string
    {
        $buf = '';
        $rem = $n;
        $emptyRetries = 0;
        while ($rem > 0) {
            $chunk = @fread($this->socket, $rem);
            if ($chunk === false) {
                $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
                $this->close();
                throw new Exception(!empty($meta['timed_out']) ? 'RustSQL socket read timed out' : 'RustSQL connection closed unexpectedly');
            }
            if ($chunk === '') {
                $meta = is_resource($this->socket) ? stream_get_meta_data($this->socket) : [];
                if (!empty($meta['timed_out'])) {
                    $this->close();
                    throw new Exception('RustSQL socket read timed out');
                }
                if (!empty($meta['eof']) || feof($this->socket) || ++$emptyRetries > 16) {
                    $this->close();
                    throw new Exception('RustSQL connection closed unexpectedly');
                }
                usleep(1000);
                continue;
            }
            $emptyRetries = 0;
            $buf .= $chunk;
            $rem -= strlen($chunk);
        }
        return $buf;
    }

    private function throwServerError(string $payload): void
    {
        if (strlen($payload) < 8) {
            $this->close();
            throw new Exception('Truncated RustSQL server error frame');
        }
        $code = (int)unpack('N', substr($payload, 0, 4))[1];
        $sqliteRaw = (int)unpack('N', substr($payload, 4, 4))[1];
        $sqliteCode = $sqliteRaw >= 0x80000000 ? $sqliteRaw - 0x100000000 : $sqliteRaw;
        $msg = 'RustSQL error';
        if (strlen($payload) >= 12) {
            try {
                [$msg] = self::unpackStr($payload, 8);
            } catch (\Throwable) {
                $this->close();
                throw new Exception('Malformed RustSQL server error message');
            }
        }
        throw new Exception($msg, $code, $sqliteCode);
    }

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
        $start = $minKey === 0 ? 0 : 1;
        $dense = [];
        for ($i = $start; $i <= $maxKey; $i++) {
            $dense[] = array_key_exists($i, $params) ? $params[$i] : null;
        }
        return $dense;
    }

    private static function packStr(string $s): string
    {
        return pack('N', strlen($s)) . $s;
    }

    /**
     * @param array<int|string, mixed>|null $params
     */
    private static function packParams(?array $params): string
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

    private static function packValue(mixed $v): string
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
    private static function unpackStr(string $buf, int $pos): array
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
    private static function unpackValue(string $buf, int $pos): array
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
