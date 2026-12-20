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
    /** @var array<int, string> */
    private array $savepoints = [];
    private bool $closed = false;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(string $dsn, ?string $username = null, ?string $password = null, array $options = [])
    {
        $cfg = DsnParser::parse($dsn, $username, $password, $options);
        $this->defaultEngineHint = $cfg['engineHint'];

        $useTls = $cfg['tlsMode'] !== 'off';
        $preferFallback = $cfg['tlsMode'] === 'prefer';
        if ($useTls && $cfg['caFile'] !== '') {
            self::validateCaPemFile($cfg['caFile']);
        }
        $endpoints = $cfg['endpoints'] ?? [[
            'connectHost' => $cfg['connectHost'],
            'peerName' => $cfg['peerName'],
            'port' => $cfg['port'],
        ]];

        $lastErr = null;
        foreach ($endpoints as $ep) {
            $this->closed = false;
            try {
                $sock = $this->dialSocket(
                    $ep['connectHost'],
                    $ep['peerName'],
                    $ep['port'],
                    $cfg['timeoutSec'],
                    $useTls,
                    $cfg['tlsMode'] === 'insecure',
                    $cfg['caFile'],
                    $preferFallback
                );
                stream_set_blocking($sock, true);
                $totalUs = max(1000, (int)round($cfg['timeoutSec'] * 1000000));
                $sec = intdiv($totalUs, 1000000);
                $usec = $totalUs % 1000000;
                stream_set_timeout($sock, $sec, $usec);
                $this->socket = $sock;
                $this->handshake($cfg['user'], $cfg['pass'], $cfg['db']);
                return;
            } catch (\Throwable $e) {
                $this->close();
                if ($e instanceof Exception && in_array($e->rustsqlCode, [1004, 1005, 1006, 1007], true)) {
                    throw $e;
                }
                $lastErr = $e;
            }
        }
        throw $lastErr ?? new Exception('No endpoints configured in RustSQL DSN');
    }

    public static function redactDsn(string $dsn): string
    {
        return DsnParser::redactDsn($dsn);
    }

    public static function isReadOnlySql(string $sql): bool
    {
        return SqlLexer::isReadOnlySql($sql);
    }

    /**
     * @param array<int|string, mixed>|null $params
     * @return array<int|string, mixed>|null
     */
    public static function normalizeParams(?array $params): ?array
    {
        return WireCodec::normalizeParams($params);
    }

    private static function validateCaPemFile(string $caFile): void
    {
        if (!is_readable($caFile)) {
            throw new Exception("Failed reading ca_pem file: {$caFile}", 1007);
        }
        $pem = @file_get_contents($caFile);
        if (!is_string($pem) || trim($pem) === '') {
            throw new Exception("Empty or unreadable ca_pem file: {$caFile}", 1007);
        }
        if (function_exists('openssl_x509_read')) {
            // Drain any stale OpenSSL error queue first so only current parse errors apply.
            if (function_exists('openssl_error_string')) {
                while (openssl_error_string() !== false) {
                }
            }
            $cert = @openssl_x509_read($pem);
            if ($cert === false) {
                throw new Exception("Invalid ca_pem certificate file: {$caFile}", 1007);
            }
        }
    }

    /**
     * @param array<int, string> $warnings
     * @return resource|false
     */
    private static function openSocketCapturingWarnings(
        string $remote,
        int &$errno,
        string &$errstr,
        float $timeoutSec,
        $ctx,
        array &$warnings
    ) {
        $warnings = [];
        if (function_exists('openssl_error_string')) {
            while (openssl_error_string() !== false) {
            }
        }
        set_error_handler(static function (int $severity, string $message) use (&$warnings): bool {
            $warnings[] = $message;
            return true;
        });
        try {
            $sock = $ctx !== null
                ? stream_socket_client($remote, $errno, $errstr, $timeoutSec, STREAM_CLIENT_CONNECT, $ctx)
                : stream_socket_client($remote, $errno, $errstr, $timeoutSec, STREAM_CLIENT_CONNECT);
        } finally {
            restore_error_handler();
        }
        if ($sock === false && function_exists('openssl_error_string')) {
            while (($ossl = openssl_error_string()) !== false) {
                $warnings[] = $ossl;
            }
        }
        return $sock;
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
                self::validateCaPemFile($caFile);
                $sslOpts['cafile'] = $caFile;
            }
            $contextOpts['ssl'] = $sslOpts;
        }
        $ctx = stream_context_create($contextOpts);

        $errno = 0;
        $errstr = '';
        $warnings = [];
        $sock = self::openSocketCapturingWarnings(
            "{$scheme}://{$connectHost}:{$port}",
            $errno,
            $errstr,
            $timeoutSec,
            $ctx,
            $warnings
        );
        if ($sock === false && $useTls) {
            $combined = trim(($errstr !== '' ? $errstr . ' | ' : '') . implode(' | ', $warnings));
            $errstrLower = strtolower($errstr);
            // Exclude non-TLS transport/DNS warning lines (which embed the hostname) before
            // inspecting SSL/OpenSSL errors so keywords in hostnames (e.g. `hostname`, `timeout`,
            // `certificate`, `x509`) can never misclassify TCP/DNS failures as TLS cert errors.
            $isDnsError = str_contains($errstrLower, 'php_network_getaddresses')
                || str_contains($errstrLower, 'getaddrinfo');
            $sslWarnings = array_filter($warnings, static function (string $w) use (&$isDnsError): bool {
                $wl = strtolower($w);
                if (str_contains($wl, 'php_network_getaddresses') || str_contains($wl, 'getaddrinfo')) {
                    $isDnsError = true;
                    return false;
                }
                return !str_contains($wl, 'unable to connect to tls://');
            });
            $sslDetail = strtolower(implode(' | ', $sslWarnings));

            $isCertError = ($errno === 0) && !$isDnsError && (
                str_contains($sslDetail, 'certificate')
                || str_contains($sslDetail, 'verify failed')
                || str_contains($sslDetail, 'self-signed')
                || str_contains($sslDetail, 'self signed')
                || str_contains($sslDetail, 'did not match')
                || str_contains($sslDetail, 'peer_name')
                || str_contains($sslDetail, 'local issuer')
                || str_contains($sslDetail, 'unknown ca')
                || str_contains($sslDetail, 'x509')
            );
            $isTlsAlert = ($errno === 0) && !$isDnsError && str_contains($sslDetail, 'alert');
            $isTimeout = !$isDnsError && (
                ($errno === 60 || $errno === 110)
                || str_contains($errstrLower, 'timed out')
                || str_contains($errstrLower, 'timeout')
                || str_contains($sslDetail, 'timed out')
                || str_contains($sslDetail, 'timeout')
            );

            $hasOpenSslErr = str_contains($sslDetail, 'ssl operation failed')
                || str_contains($sslDetail, 'openssl error');
            // Strict allowlist for tls=prefer plaintext fallback: only allow when the peer
            // rejected ClientHello as a plaintext listener (immediate EOF/close or non-TLS record),
            // failing closed on TLS fatal alerts, certificate errors, and timeouts.
            $isPlaintextRejection = ($errno === 0)
                && !$isDnsError
                && !$isCertError
                && !$isTlsAlert
                && !$isTimeout
                && (
                    ($hasOpenSslErr && (
                        str_contains($sslDetail, 'wrong version number')
                        || str_contains($sslDetail, 'unexpected eof')
                        || str_contains($sslDetail, 'http request')
                        || str_contains($sslDetail, 'packet length too long')
                        || str_contains($sslDetail, 'unknown protocol')
                    ))
                    || (!$hasOpenSslErr && str_contains($sslDetail, 'failed to enable crypto'))
                );

            if ($isCertError) {
                throw new Exception("RustSQL TLS certificate verification failed ({$errno}): {$combined}", 1007);
            }
            if ($preferFallback && $isPlaintextRejection) {
                $errno = 0;
                $errstr = '';
                $plainWarnings = [];
                $sock = self::openSocketCapturingWarnings(
                    "tcp://{$connectHost}:{$port}",
                    $errno,
                    $errstr,
                    $timeoutSec,
                    null,
                    $plainWarnings
                );
                if ($sock === false) {
                    $warnings = $plainWarnings;
                }
            }
        }
        if ($sock === false) {
            $detail = $errstr !== ''
                ? $errstr
                : ($warnings !== [] ? implode(' | ', $warnings) : 'unknown error');
            throw new Exception("RustSQL connect failed ({$errno}): {$detail}");
        }
        return $sock;
    }

    private function handshake(string $user, string $pass, string $db): void
    {
        // 1. AuthHello (client_caps = 0 -> uncompressed pure stdlib)
        $hello = pack('n', self::PROTO_VERSION)
            . WireCodec::packStr($user)
            . WireCodec::packStr($db)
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
        [$dbName] = WireCodec::unpackStr($payload, 8);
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
        $this->writeFrame(self::MSG_USE_DB, 0, WireCodec::packStr($db));
        [$mt, , $payload] = $this->readFrame();
        if ($mt === self::MSG_ERROR) {
            $this->throwServerError($payload);
        }
        if ($mt !== self::MSG_AUTH_OK || strlen($payload) < 12) {
            $this->close();
            throw new Exception(sprintf('Unexpected UseDb reply 0x%02x', $mt));
        }
        try {
            [$dbName] = WireCodec::unpackStr($payload, 8);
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
        $payload = chr($hint) . WireCodec::packStr($sql) . WireCodec::packParams($params);
        $this->writeFrame(self::MSG_QUERY, 0, $payload);
        try {
            $res = $this->readQueryResult();
        } catch (\Throwable $e) {
            if (!$this->isClosed()) {
                $this->markTxIfFailedMultiStmt($sql);
            }
            throw $e;
        }
        $this->updateTxState($sql);
        return $res;
    }

    public function clearTxState(): void
    {
        $this->inTransaction = false;
        $this->explicitTx = false;
        $this->savepoints = [];
    }

    /**
     * @return array{stmtId: int, paramCount: int}
     */
    public function prepare(string $sql): array
    {
        $this->ensureOpen();
        $this->writeFrame(self::MSG_PREPARE, 0, WireCodec::packStr($sql));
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
        $payload = pack('NC', $stmtId, $hint) . WireCodec::packParams($params);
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
                        [$name, $pos] = WireCodec::unpackStr($payload, $pos);
                        [$decl, $pos] = WireCodec::unpackStr($payload, $pos);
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
                            [$val, $tag, $pos] = WireCodec::unpackValue($payload, $pos);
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

    private function markTxIfFailedMultiStmt(string $sql): void
    {
        $stmts = SqlLexer::splitSqlStatements($sql);
        if (count($stmts) <= 1) {
            return;
        }
        foreach ($stmts as $stmt) {
            $toks = SqlLexer::leadingSqlTokens($stmt, 1);
            if ($toks === []) {
                continue;
            }
            if ($toks[0] === 'BEGIN') {
                $this->inTransaction = true;
                $this->explicitTx = true;
            } elseif ($toks[0] === 'SAVEPOINT') {
                $this->inTransaction = true;
            }
        }
    }

    private function updateTxState(string $sql): void
    {
        foreach (SqlLexer::splitSqlStatements($sql) as $stmt) {
            $toks = SqlLexer::lexStmtHeadTokens($stmt, 5);
            if ($toks === []) {
                continue;
            }
            $kw = strtoupper($toks[0]);
            if ($kw === 'BEGIN') {
                $this->inTransaction = true;
                $this->explicitTx = true;
            } elseif ($kw === 'SAVEPOINT') {
                $this->inTransaction = true;
                $this->savepoints[] = strtolower($toks[1] ?? '');
            } elseif ($kw === 'RELEASE') {
                $name = (isset($toks[1], $toks[2]) && strtoupper($toks[1]) === 'SAVEPOINT')
                    ? strtolower($toks[2])
                    : strtolower($toks[1] ?? '');
                $found = -1;
                for ($i = count($this->savepoints) - 1; $i >= 0; $i--) {
                    if ($this->savepoints[$i] === $name) {
                        $found = $i;
                        break;
                    }
                }
                if ($found >= 0) {
                    array_splice($this->savepoints, $found);
                } elseif ($this->savepoints !== []) {
                    array_pop($this->savepoints);
                }
                if (!$this->explicitTx && $this->savepoints === []) {
                    $this->inTransaction = false;
                }
            } elseif ($kw === 'COMMIT' || $kw === 'END') {
                $this->inTransaction = false;
                $this->explicitTx = false;
                $this->savepoints = [];
            } elseif ($kw === 'ROLLBACK') {
                $idx = 1;
                if (isset($toks[$idx]) && strtoupper($toks[$idx]) === 'TRANSACTION') {
                    $idx++;
                }
                if (isset($toks[$idx]) && strtoupper($toks[$idx]) === 'TO') {
                    $idx++;
                    if (isset($toks[$idx]) && strtoupper($toks[$idx]) === 'SAVEPOINT') {
                        $idx++;
                    }
                    if (isset($toks[$idx])) {
                        $target = strtolower($toks[$idx]);
                        for ($i = count($this->savepoints) - 1; $i >= 0; $i--) {
                            if ($this->savepoints[$i] === $target) {
                                array_splice($this->savepoints, $i + 1);
                                break;
                            }
                        }
                    }
                } else {
                    $this->inTransaction = false;
                    $this->explicitTx = false;
                    $this->savepoints = [];
                }
            }
        }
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
        $hdr = 'RS' . pack('CCN', $msgType, $flags, $payloadLen);
        if ($payloadLen === 0) {
            $this->writeAll($hdr);
        } elseif ($payloadLen <= self::WRITE_CHUNK_SIZE - 8) {
            // Coalesce header + payload into a single fwrite() to avoid TCP Nagle/delayed-ACK stalls.
            $this->writeAll($hdr . $payload);
        } else {
            $this->writeAll($hdr);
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
                [$msg] = WireCodec::unpackStr($payload, 8);
            } catch (\Throwable) {
                $this->close();
                throw new Exception('Malformed RustSQL server error message');
            }
        }
        throw new Exception($msg, $code, $sqliteCode);
    }
}
