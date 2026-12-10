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
    private bool $closed = false;

    /**
     * @param array<string, mixed> $options
     */
    public function __construct(string $dsn, ?string $username = null, ?string $password = null, array $options = [])
    {
        $normalized = $dsn;
        if (str_starts_with($normalized, 'rustsql:') && !str_starts_with($normalized, 'rustsql://')) {
            $normalized = 'rustsql://' . substr($normalized, 8);
        }
        $parts = parse_url($normalized);
        if (!is_array($parts) || ($parts['scheme'] ?? '') !== 'rustsql') {
            throw new Exception("Invalid RustSQL DSN: {$dsn}");
        }

        $host = $parts['host'] ?? '127.0.0.1';
        $port = (int)($parts['port'] ?? 6330);
        $user = $username !== null && $username !== ''
            ? $username
            : (isset($parts['user']) && $parts['user'] !== '' ? rawurldecode($parts['user']) : 'root');
        $pass = $password !== null
            ? $password
            : (isset($parts['pass']) ? rawurldecode($parts['pass']) : '');

        $path = ltrim($parts['path'] ?? '', '/');
        $slashPos = strpos($path, '/');
        $db = $slashPos === false ? $path : substr($path, 0, $slashPos);
        if ($db === '') {
            $db = 'default';
        }

        $query = [];
        if (isset($parts['query'])) {
            parse_str($parts['query'], $query);
        }

        $timeoutSec = isset($query['timeout_ms']) ? max(1.0, ((float)$query['timeout_ms']) / 1000.0) : 10.0;
        if (isset($options['timeout']) && is_numeric($options['timeout'])) {
            $timeoutSec = max(1.0, (float)$options['timeout']);
        }

        $eng = strtolower((string)($query['engine'] ?? 'auto'));
        $this->defaultEngineHint = $eng === 'olap' ? 1 : ($eng === 'sqlite' ? 2 : 0);

        $tlsMode = strtolower((string)($options['tls'] ?? $query['tls'] ?? 'off'));
        $caFile = (string)($options['ca_pem'] ?? $query['ca_pem'] ?? '');
        $useTls = in_array($tlsMode, ['require', 'on', 'true', 'insecure'], true) || $caFile !== '';

        $scheme = $useTls ? 'tls' : 'tcp';
        $contextOpts = [];
        if ($useTls) {
            $verify = $tlsMode !== 'insecure';
            $sslOpts = [
                'verify_peer' => $verify,
                'verify_peer_name' => $verify,
                'allow_self_signed' => !$verify,
                'peer_name' => $host,
            ];
            if ($caFile !== '') {
                $sslOpts['cafile'] = $caFile;
            }
            $contextOpts['ssl'] = $sslOpts;
        }
        $ctx = stream_context_create($contextOpts);

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client(
            "{$scheme}://{$host}:{$port}",
            $errno,
            $errstr,
            $timeoutSec,
            STREAM_CLIENT_CONNECT,
            $ctx
        );
        if ($sock === false) {
            throw new Exception("RustSQL connect failed ({$errno}): {$errstr}");
        }
        stream_set_blocking($sock, true);
        stream_set_timeout($sock, (int)ceil($timeoutSec), 0);
        $this->socket = $sock;

        try {
            $this->handshake($user, $pass, $db);
        } catch (\Throwable $e) {
            $this->close();
            throw $e;
        }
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
            throw new Exception(sprintf('Unexpected UseDb reply 0x%02x', $mt));
        }
        [$dbName] = self::unpackStr($payload, 8);
        $this->database = $dbName;
    }

    /**
     * @param array<int|string, mixed>|null $params
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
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
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
     */
    public function executePrepared(int $stmtId, ?array $params = null, ?int $engineHint = null): array
    {
        $this->ensureOpen();
        $hint = $engineHint ?? $this->defaultEngineHint;
        $payload = pack('NC', $stmtId, $hint) . self::packParams($params);
        $this->writeFrame(self::MSG_EXECUTE, 0, $payload);
        return $this->readQueryResult();
    }

    public function closePrepared(int $stmtId): void
    {
        if ($this->isClosed()) {
            return;
        }
        try {
            $this->writeFrame(self::MSG_CLOSE_STMT, 0, pack('N', $stmtId));
        } catch (\Throwable) {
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
        $bytes = $this->dumpDatabase();
        $tmpPath = $destPath . '.rustsql.' . getmypid() . '.tmp';
        $written = @file_put_contents($tmpPath, $bytes);
        if ($written === false) {
            throw new Exception("Failed writing backup file: {$destPath}");
        }
        if (!@rename($tmpPath, $destPath)) {
            @unlink($tmpPath);
            throw new Exception("Failed moving backup file into place: {$destPath}");
        }
        return $written;
    }

    /**
     * @return array{columns: array<int, array{name: string, declType: string}>, rows: array<int, array<int, mixed>>, hasResultSet: bool, rowsAffected: int, lastInsertRowid: int, engine: string, elapsedUs: int}
     */
    private function readQueryResult(): array
    {
        $columns = [];
        $hasResultSet = false;
        $rows = [];

        while (true) {
            [$mt, , $payload] = $this->readFrame();
            if ($mt === self::MSG_RESULT_HEADER) {
                $hasResultSet = true;
                $engByte = ord($payload[0]);
                $this->lastEngine = $engByte === 1 ? 'OLAP' : 'SQLITE';
                $colCount = unpack('N', substr($payload, 1, 4))[1];
                $pos = 5;
                $columns = [];
                for ($i = 0; $i < $colCount; $i++) {
                    [$name, $pos] = self::unpackStr($payload, $pos);
                    [$decl, $pos] = self::unpackStr($payload, $pos);
                    $columns[] = ['name' => $name, 'declType' => $decl];
                }
            } elseif ($mt === self::MSG_ROW_CHUNK) {
                $hdr = unpack('Nrc/Ncc', substr($payload, 0, 8));
                $rc = $hdr['rc'];
                $cc = $hdr['cc'];
                $pos = 8;
                for ($r = 0; $r < $rc; $r++) {
                    $row = [];
                    for ($c = 0; $c < $cc; $c++) {
                        [$val, $pos] = self::unpackValue($payload, $pos);
                        $row[] = $val;
                    }
                    $rows[] = $row;
                }
            } elseif ($mt === self::MSG_RESULT_END) {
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
                    'hasResultSet' => $hasResultSet,
                    'rowsAffected' => $affected,
                    'lastInsertRowid' => $lastId,
                    'engine' => $this->lastEngine,
                    'elapsedUs' => $elapsedUs,
                ];
            } elseif ($mt === self::MSG_ERROR) {
                $this->throwServerError($payload);
            } else {
                throw new Exception(sprintf('Unexpected result message 0x%02x', $mt));
            }
        }
    }

    private function updateTxState(string $sql): void
    {
        $up = strtoupper(ltrim($sql));
        if (str_starts_with($up, 'BEGIN')) {
            $this->inTransaction = true;
        } elseif (
            (str_starts_with($up, 'COMMIT') || str_starts_with($up, 'END') || str_starts_with($up, 'ROLLBACK'))
            && !str_contains($up, ' TO ')
        ) {
            $this->inTransaction = false;
        }
    }

    private function ensureOpen(): void
    {
        if ($this->isClosed()) {
            throw new Exception('RustSQL connection is closed');
        }
    }

    private function writeFrame(int $msgType, int $flags, string $payload): void
    {
        $frame = "RS" . pack('CCN', $msgType, $flags, strlen($payload)) . $payload;
        $total = strlen($frame);
        $sent = 0;
        while ($sent < $total) {
            $n = @fwrite($this->socket, substr($frame, $sent));
            if ($n === false || $n === 0) {
                throw new Exception('Failed writing frame to RustSQL server');
            }
            $sent += $n;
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
            throw new Exception('Invalid RustSQL frame magic');
        }
        $u = unpack('Cmt/Cflags/Nlen', substr($hdr, 2, 6));
        $len = (int)$u['len'];
        if ($len > self::MAX_PAYLOAD_LEN) {
            throw new Exception("RustSQL frame payload too large: {$len}");
        }
        $payload = $len > 0 ? $this->recvExact($len) : '';
        return [(int)$u['mt'], (int)$u['flags'], $payload];
    }

    private function recvExact(int $n): string
    {
        $buf = '';
        $rem = $n;
        while ($rem > 0) {
            $chunk = @fread($this->socket, $rem);
            if ($chunk === false || $chunk === '') {
                throw new Exception('RustSQL connection closed unexpectedly');
            }
            $buf .= $chunk;
            $rem -= strlen($chunk);
        }
        return $buf;
    }

    private function throwServerError(string $payload): void
    {
        if (strlen($payload) < 8) {
            throw new Exception('RustSQL server error');
        }
        $code = (int)unpack('N', substr($payload, 0, 4))[1];
        $sqliteRaw = (int)unpack('N', substr($payload, 4, 4))[1];
        $sqliteCode = $sqliteRaw >= 0x80000000 ? $sqliteRaw - 0x100000000 : $sqliteRaw;
        $msg = 'RustSQL error';
        if (strlen($payload) >= 12) {
            [$msg] = self::unpackStr($payload, 8);
        }
        throw new Exception($msg, $code, $sqliteCode);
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
        if ($params === null || $params === []) {
            return "\x00";
        }
        $isAssoc = false;
        foreach (array_keys($params) as $k) {
            if (is_string($k)) {
                $isAssoc = true;
                break;
            }
        }
        if ($isAssoc) {
            $out = "\x02" . pack('N', count($params));
            foreach ($params as $k => $v) {
                $out .= self::packStr((string)$k) . self::packValue($v);
            }
            return $out;
        }
        $vals = array_values($params);
        $out = "\x01" . pack('N', count($vals));
        foreach ($vals as $v) {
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
        $len = (int)unpack('N', substr($buf, $pos, 4))[1];
        $pos += 4;
        return [substr($buf, $pos, $len), $pos + $len];
    }

    /**
     * @return array{0: mixed, 1: int}
     */
    private static function unpackValue(string $buf, int $pos): array
    {
        $tag = ord($buf[$pos]);
        $pos++;
        return match ($tag) {
            0 => [null, $pos],
            1 => [(int)unpack('J', substr($buf, $pos, 8))[1], $pos + 8],
            2 => [(float)unpack('E', substr($buf, $pos, 8))[1], $pos + 8],
            3, 4 => self::unpackStr($buf, $pos),
            default => throw new Exception("Unknown RustSQL value tag: {$tag}"),
        };
    }
}
