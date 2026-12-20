<?php

declare(strict_types=1);

error_reporting(E_ALL);
set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    throw new \ErrorException($message, 0, $severity, $file, $line);
});

spl_autoload_register(static function (string $class): void {
    $prefix = 'RustSql\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = __DIR__ . '/../src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

use RustSql\Blob;
use RustSql\DsnParser;
use RustSql\Exception as RustSqlException;
use RustSql\PDO;
use RustSql\SQLite3;
use RustSql\WireClient;

function assertTrue(bool $cond, string $msg): void
{
    if (!$cond) {
        throw new \RuntimeException("ASSERTION FAILED: {$msg}");
    }
}

// 1. Non-finite timeout_ms (1e309 -> INF) and non-finite timeout option must be rejected.
$rejectedInf = false;
try {
    DsnParser::parse('rustsql://root:pw@127.0.0.1:6330/default?timeout_ms=1e309');
} catch (RustSqlException) {
    $rejectedInf = true;
}
assertTrue($rejectedInf, 'timeout_ms=1e309 must be rejected');

$rejectedOptInf = false;
try {
    DsnParser::parse('rustsql://root:pw@127.0.0.1:6330/default', null, null, ['timeout' => INF]);
} catch (RustSqlException) {
    $rejectedOptInf = true;
}
assertTrue($rejectedOptInf, 'timeout=INF option must be rejected');

// 2. Corrupt ca_pem file must fail fast with rustsqlCode=1007 before dialing endpoints.
$badCa = tempnam(sys_get_temp_dir(), 'rs_bad_ca_');
file_put_contents($badCa, "NOT A VALID PEM CERTIFICATE\n");
$badCaRejected = false;
try {
    new WireClient("rustsql://root:pw@127.0.0.1:1/default?tls=require&ca_pem=" . rawurlencode($badCa));
} catch (RustSqlException $e) {
    if ($e->rustsqlCode === 1007) {
        $badCaRejected = true;
    }
} finally {
    @unlink($badCa);
}
assertTrue($badCaRejected, 'corrupt ca_pem must fail fast with rustsqlCode 1007');

// 3. Local PDO & SQLite3 bindParam deferred Blob assignment (bound as null, then mutated to Blob).
$pdo = new PDO(':memory:');
$pdo->exec('CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)');
$st = $pdo->prepare('INSERT INTO blobs (id, data) VALUES (1, :b)');
$val = null;
$st->bindParam(':b', $val);
$val = new Blob("\x00\x01\xFF");
$st->execute();
$row = $pdo->query('SELECT typeof(data), length(data), hex(data) FROM blobs WHERE id = 1')->fetch(PDO::FETCH_NUM);
assertTrue($row[0] === 'blob' && (int)$row[1] === 3 && $row[2] === '0001FF', 'PDO local bindParam deferred Blob failed: ' . json_encode($row));

$sq = new SQLite3(':memory:');
$sq->exec('CREATE TABLE blobs (id INTEGER PRIMARY KEY, data BLOB)');
$sqSt = $sq->prepare('INSERT INTO blobs (id, data) VALUES (1, :b)');
$val2 = null;
$sqSt->bindParam(':b', $val2);
$val2 = new Blob("\xAA\x00\xBB");
$sqSt->execute();
$sqRow = $sq->querySingle('SELECT typeof(data) || ":" || hex(data) FROM blobs WHERE id = 1');
assertTrue($sqRow === 'blob:AA00BB', 'SQLite3 local bindParam deferred Blob failed: ' . var_export($sqRow, true));

// 4. PHP 8.5/8.6 zero E_DEPRECATED warnings on sqliteCreateFunction and private property Reflection.
assertTrue($pdo->sqliteCreateFunction('rs_double', static fn($x) => $x * 2, 1), 'sqliteCreateFunction failed');
assertTrue((int)$pdo->query('SELECT rs_double(21)')->fetchColumn() === 42, 'sqliteCreateFunction result mismatch');

class PrivateDto {
    private mixed $secret = null;
    public function getSecret(): mixed { return $this->secret; }
}
$dtoStmt = new \RustSql\PDOStatement($pdo, 'SELECT 1 AS secret', null, null, [
    'columns' => [['name' => 'secret', 'declType' => 'INTEGER']],
    'rows' => [[99]],
    'hasResultSet' => true,
    'rowsAffected' => 0,
    'lastInsertRowid' => 0,
    'engine' => 'SQLITE',
    'elapsedUs' => 0,
]);
$dto = $dtoStmt->fetchObject(PrivateDto::class);
assertTrue($dto instanceof PrivateDto && $dto->getSecret() === 99, 'PDOStatement private property hydration failed');

// 5. Multi-host failover must fail fast on Auth error (rustsqlCode=1004) without dialing host 2.
$mockScript = <<<'PHP'
<?php
$s1 = stream_socket_server('tcp://127.0.0.1:0', $e1, $m1);
$s2 = stream_socket_server('tcp://127.0.0.1:0', $e2, $m2);
$a1 = stream_socket_get_name($s1, false);
$a2 = stream_socket_get_name($s2, false);
echo "{$a1}|{$a2}\n";
fflush(STDOUT);
$c1 = @stream_socket_accept($s1, 5);
if ($c1) {
    // Read AuthHello frame (8 bytes header + payload)
    $hdr = fread($c1, 8);
    if (strlen($hdr) === 8) {
        $len = unpack('N', substr($hdr, 4, 4))[1];
        if ($len > 0) { fread($c1, $len); }
    }
    // Reply MSG_ERROR (0x30) with rustsqlCode=1004, sqliteCode=0, msg="auth failed"
    $msg = "auth failed";
    $payload = pack('N', 1004) . pack('N', 0) . pack('N', strlen($msg)) . $msg;
    $frame = "RS\x30\x00" . pack('N', strlen($payload)) . $payload;
    fwrite($c1, $frame);
    fflush($c1);
    fclose($c1);
}
// Wait briefly to see if client erroneously fails over to host 2
$c2 = @stream_socket_accept($s2, 0.5);
echo ($c2 !== false ? "HOST2_HIT\n" : "HOST2_CLEAN\n");
if ($c2) { fclose($c2); }
fclose($s1);
fclose($s2);
PHP;

$proc = proc_open([PHP_BINARY, '-r', substr($mockScript, 6)], [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
], $pipes);
assertTrue(is_resource($proc), 'failed to spawn mock failover server');
$addrs = trim((string)fgets($pipes[1]));
[$addr1, $addr2] = explode('|', $addrs);
$authCode = 0;
try {
    new WireClient("rustsql://root:wrong@{$addr1},{$addr2}/default?timeout_ms=2000");
} catch (RustSqlException $e) {
    $authCode = $e->rustsqlCode;
}
$host2Status = trim((string)fgets($pipes[1]));
fclose($pipes[0]);
fclose($pipes[1]);
fclose($pipes[2]);
proc_close($proc);
assertTrue($authCode === 1004, "expected auth error 1004, got {$authCode}");
assertTrue($host2Status === 'HOST2_CLEAN', "failover must NOT dial host 2 on auth error 1004, got {$host2Status}");

// 6. tls=prefer MUST NOT silently downgrade to plaintext when server presents an untrusted/self-signed cert!
$certFile = tempnam(sys_get_temp_dir(), 'rs_self_cert_');
$pkey = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$csr = openssl_csr_new(['commonName' => 'untrusted.example.test'], $pkey);
$x509 = openssl_csr_sign($csr, null, $pkey, 1);
openssl_x509_export($x509, $certPem);
openssl_pkey_export($pkey, $keyPem);
file_put_contents($certFile, $certPem . "\n" . $keyPem);

$tlsMock = <<<'PHP'
<?php
$certFile = $argv[1];
$s = stream_socket_server('tcp://127.0.0.1:0', $e, $m);
echo stream_socket_get_name($s, false) . "\n";
fflush(STDOUT);
$c1 = @stream_socket_accept($s, 5);
if ($c1) {
    stream_context_set_option($c1, 'ssl', 'local_cert', $certFile);
    stream_context_set_option($c1, 'ssl', 'verify_peer', false);
    @stream_socket_enable_crypto($c1, true, STREAM_CRYPTO_METHOD_TLS_SERVER);
    @fclose($c1);
}
// If tls=prefer erroneously downgraded to plaintext, client will reconnect on plain TCP!
$c2 = @stream_socket_accept($s, 0.5);
echo ($c2 !== false ? "DOWNGRADED_TO_PLAINTEXT\n" : "NO_DOWNGRADE\n");
if ($c2) { fclose($c2); }
fclose($s);
PHP;

$tlsProc = proc_open([PHP_BINARY, '-r', substr($tlsMock, 6), '--', $certFile], [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
], $tlsPipes);
assertTrue(is_resource($tlsProc), 'failed to spawn mock TLS server');
$tlsAddr = trim((string)fgets($tlsPipes[1]));
$tlsThrew = false;
try {
    new WireClient("rustsql://root:pw@{$tlsAddr}/default?tls=prefer&timeout_ms=2000");
} catch (RustSqlException) {
    $tlsThrew = true;
}
$downgradeStatus = trim((string)fgets($tlsPipes[1]));
fclose($tlsPipes[0]);
fclose($tlsPipes[1]);
fclose($tlsPipes[2]);
proc_close($tlsProc);
@unlink($certFile);
assertTrue($tlsThrew, 'tls=prefer against untrusted cert must fail');
assertTrue(
    $downgradeStatus === 'NO_DOWNGRADE',
    "tls=prefer MUST NOT downgrade to plaintext after cert verification failure, got {$downgradeStatus}"
);

// 7. tls=prefer MUST NOT downgrade to plaintext on TLS fatal alert!
$alertMock = <<<'PHP'
<?php
$s = stream_socket_server('tcp://127.0.0.1:0', $e, $m);
echo stream_socket_get_name($s, false) . "\n";
fflush(STDOUT);
$c1 = @stream_socket_accept($s, 5);
if ($c1) {
    @fread($c1, 5);
    @fwrite($c1, "\x15\x03\x03\x00\x02\x02\x28");
    @fclose($c1);
}
$c2 = @stream_socket_accept($s, 0.5);
echo ($c2 !== false ? "DOWNGRADED_ON_ALERT\n" : "NO_DOWNGRADE_ON_ALERT\n");
if ($c2) { fclose($c2); }
fclose($s);
PHP;
$alertProc = proc_open([PHP_BINARY, '-r', substr($alertMock, 6)], [
    0 => ['pipe', 'r'],
    1 => ['pipe', 'w'],
    2 => ['pipe', 'w'],
], $alertPipes);
assertTrue(is_resource($alertProc), 'failed to spawn mock TLS alert server');
$alertAddr = trim((string)fgets($alertPipes[1]));
$alertThrew = false;
try {
    new WireClient("rustsql://root:pw@{$alertAddr}/default?tls=prefer&timeout_ms=2000");
} catch (RustSqlException) {
    $alertThrew = true;
}
$alertStatus = trim((string)fgets($alertPipes[1]));
fclose($alertPipes[0]);
fclose($alertPipes[1]);
fclose($alertPipes[2]);
proc_close($alertProc);
assertTrue($alertThrew, 'tls=prefer against TLS fatal alert must fail');
assertTrue(
    $alertStatus === 'NO_DOWNGRADE_ON_ALERT',
    "tls=prefer MUST NOT downgrade on TLS fatal alert, got {$alertStatus}"
);

// 8. Real DNS (getaddrinfo) failure on a hostname containing 'hostname'/'certificate' must NOT
//    be misclassified as code 1007 TLS cert error (would abort multi-host failover).
$dnsCode = -1;
try {
    new WireClient('rustsql://root:pw@definitely-nonexistent-certificate-hostname-99999.local:6330/default?tls=require&timeout_ms=500');
} catch (RustSqlException $e) {
    $dnsCode = $e->rustsqlCode;
}
assertTrue($dnsCode !== 1007, "DNS/TCP connect failure on hostname-keyword host must not be classified as code 1007 cert error, got {$dnsCode}");

// 9. Local SQLite3Stmt::bindParam must immediately reject invalid param names and reflect values in getSQL(true)
$sqLocal = new \RustSql\SQLite3(':memory:');
$sqLocal->exec('CREATE TABLE lb (id INT, b BLOB)');
$stLocal = $sqLocal->prepare('SELECT :x');
$badVal = 123;
assertTrue($stLocal->bindParam(':typo', $badVal) === false, 'invalid bindParam name must return false');
$goodVal = 456;
assertTrue($stLocal->bindParam(':x', $goodVal, SQLITE3_INTEGER) === true, 'valid bindParam must return true');
assertTrue(str_contains((string)$stLocal->getSQL(true), '456'), 'getSQL(true) must reflect bound param before execute()');
$stLocal->close();
$sqLocal->close();

echo "PHP security & failover test suite PASSED!\n";
