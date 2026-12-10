<?php

declare(strict_types=1);

// Simple PSR-4 autoloader so this test runs with zero Composer install required.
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
use RustSql\Exception;
use RustSql\PDO;
use RustSql\SQLite3;

function check(bool $cond, string $msg): void
{
    if (!$cond) {
        fwrite(STDERR, "FAILED: {$msg}\n");
        exit(1);
    }
}

function runPdoSuite(string $dsn, bool $expectRemote): void
{
    $pdo = new PDO($dsn);
    check($pdo->isRemote() === $expectRemote, 'isRemote mismatch');
    check($pdo->ping() === true, 'ping must succeed');

    $pdo->exec('DROP TABLE IF EXISTS php_orders');
    $pdo->exec('CREATE TABLE php_orders (id INTEGER PRIMARY KEY, region TEXT, amount REAL, raw BLOB)');

    $pdo->beginTransaction();
    check($pdo->inTransaction() === true, 'inTransaction should be true');
    $stmt = $pdo->prepare('INSERT INTO php_orders (id, region, amount, raw) VALUES (?, ?, ?, ?)');
    check($stmt !== false, 'prepare insert');
    for ($i = 1; $i <= 30; $i++) {
        $region = $i % 2 === 0 ? 'APAC' : 'EMEA';
        $stmt->execute([$i, $region, $i * 2.5, new Blob("\xDE\xAD\xBE\xEF")]);
    }
    $pdo->commit();
    check($pdo->inTransaction() === false, 'inTransaction should be false after commit');

    // Rollback check
    $pdo->beginTransaction();
    $pdo->exec("INSERT INTO php_orders VALUES (999, 'TMP', 1.0, NULL)");
    $pdo->rollBack();
    $cnt999 = $pdo->query('SELECT COUNT(*) FROM php_orders WHERE id = 999')->fetchColumn();
    check((int)$cnt999 === 0, 'rollback must discard uncommitted row');

    // Constraint violation caught as standard \PDOException
    $caughtPdoEx = false;
    try {
        $pdo->exec("INSERT INTO php_orders VALUES (1, 'DUP', 1.0, NULL)");
    } catch (\PDOException $e) {
        $caughtPdoEx = true;
    }
    check($caughtPdoEx, 'UNIQUE violation must be catchable as \\PDOException');

    // Named params + FETCH_ASSOC + FETCH_OBJ + FETCH_KEY_PAIR + FETCH_UNIQUE + FETCH_GROUP + fetchColumn(NULL)
    $q = $pdo->prepare('SELECT region, COUNT(*) AS cnt FROM php_orders WHERE id <= :max_id GROUP BY region ORDER BY region');
    $q->bindValue(':max_id', 30, PDO::PARAM_INT);
    $q->execute();
    $pairs = $q->fetchAll(PDO::FETCH_KEY_PAIR);
    check(($pairs['APAC'] ?? 0) == 15 && ($pairs['EMEA'] ?? 0) == 15, 'FETCH_KEY_PAIR aggregation');

    $uq = $pdo->query('SELECT region, COUNT(*) AS cnt FROM php_orders GROUP BY region ORDER BY region');
    $unique = $uq->fetchAll(PDO::FETCH_UNIQUE | PDO::FETCH_ASSOC);
    check(isset($unique['APAC']['cnt']) && !array_key_exists('region', $unique['APAC']), 'FETCH_UNIQUE must key by col 0 and strip col 0');

    $gq = $pdo->query('SELECT region, id FROM php_orders WHERE id <= 4 ORDER BY id');
    $grouped = $gq->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_COLUMN);
    check(count($grouped['APAC'] ?? []) === 2 && count($grouped['EMEA'] ?? []) === 2, 'FETCH_GROUP | FETCH_COLUMN');

    $nullStmt = $pdo->query('SELECT NULL AS n UNION ALL SELECT 42');
    check($nullStmt->fetchColumn(0) === null, 'fetchColumn must return null for SQL NULL, not false');
    check((int)$nullStmt->fetchColumn(0) === 42, 'fetchColumn must continue after SQL NULL');
    check($nullStmt->fetchColumn(0) === false, 'fetchColumn must return false at EOF');

    if ($expectRemote) {
        $olap = $pdo->query('/*+ ENGINE(OLAP) */ SELECT COUNT(*) FROM php_orders');
        check($pdo->lastEngine() === 'OLAP', 'expected OLAP engine');
        check((int)$olap->fetchColumn() === 30, 'OLAP count == 30');

        $snap = $pdo->serialize();
        check(str_starts_with($snap, "SQLite format 3\0"), 'serialize() SQLite header');

        $bk = tempnam(sys_get_temp_dir(), 'rustsql_php_pdo_');
        try {
            $written = $pdo->backup($bk);
            check($written === strlen($snap), 'backup size mismatch');
        } finally {
            @unlink($bk);
        }

        // Round 2 PHP regressions (PHP2-02..PHP2-06)
        check($pdo->quote('ignored', PDO::PARAM_NULL) === 'NULL', 'PHP2-03 quote PARAM_NULL');
        check($pdo->quote("abc\0def") === "'abc'", 'PHP2-03 quote NUL truncation');

        // PHP2-02: FETCH_CLASS populates private property before constructor
        $cls = new class {
            private string $region = '';
            public string $seenInCtor = '';
            public function __construct()
            {
                $this->seenInCtor = $this->region;
            }
        };
        $clsName = get_class($cls);
        $cs = $pdo->query("SELECT 'APAC' AS region");
        $obj = $cs->fetchAll(PDO::FETCH_CLASS, $clsName)[0];
        check($obj->seenInCtor === 'APAC', 'PHP2-02 FETCH_CLASS must populate private props before __construct');

        // PHP2-02: execute($params) sparse positional gap -> NULL, mixed keys rejected
        $spStmt = $pdo->prepare('SELECT ?, ?, ?');
        $spStmt->execute([1 => 'a', 3 => 'c']);
        $spRow = $spStmt->fetch(PDO::FETCH_NUM);
        check($spRow === ['a', null, 'c'], 'PHP2-02 sparse positional params in execute()');
        $caughtMixed = false;
        try {
            $spStmt->execute([0 => 'a', ':b' => 'b']);
        } catch (\Throwable) {
            $caughtMixed = true;
        }
        check($caughtMixed, 'PHP2-02 mixed positional & named params must fail');

        // PHP2-04: named bindValue ':x' vs 'x' dedup
        $ns = $pdo->prepare('SELECT :x');
        $ns->bindValue(':x', 1, PDO::PARAM_INT);
        $ns->bindValue('x', 2, PDO::PARAM_INT);
        $ns->execute();
        check((int)$ns->fetchColumn() === 2, 'PHP2-04 named key dedup');

        // FIX-08b: FETCH_GROUP | FETCH_COLUMN explicit column index, Blob in execute(), bindColumn type coercion
        $grpStmt = $pdo->query("SELECT 'g1' AS grp, 'a' AS c1, 'b' AS c2 UNION ALL SELECT 'g1', 'c', 'd'");
        $grouped = $grpStmt->fetchAll(PDO::FETCH_GROUP | PDO::FETCH_COLUMN, 2);
        check($grouped === ['g1' => ['b', 'd']], 'FIX-08b FETCH_GROUP|FETCH_COLUMN col 2');
        $blobExec = $pdo->prepare('SELECT typeof(?)');
        $blobExec->execute([new \RustSql\Blob("\x01\x02")]);
        check($blobExec->fetchColumn() === 'blob', 'FIX-08b Blob in execute() must bind as BLOB');
    }

    $pdo->close();
    // PHP2-03: operating on closed connection throws Exception even with zend.assertions=-1
    $caughtClosed = false;
    try {
        $pdo->inTransaction();
    } catch (\Throwable) {
        $caughtClosed = true;
    }
    check($caughtClosed, 'PHP2-03 closed PDO must throw Exception without relying on assert()');
}

function runSqlite3Suite(string $target, bool $expectRemote): void
{
    $db = new SQLite3($target);
    check($db->isRemote() === $expectRemote, 'SQLite3 isRemote mismatch');
    $db->exec('DROP TABLE IF EXISTS php_s3; CREATE TABLE php_s3 (id INTEGER PRIMARY KEY, name TEXT)');

    $st = $db->prepare('INSERT INTO php_s3 (id, name) VALUES (:id, :name)');
    check($st !== false, 'SQLite3::prepare');
    $st->bindValue(':id', 1, SQLite3::INTEGER);
    $st->bindValue(':name', 'alice', SQLite3::TEXT);
    $st->execute();
    $st->close();

    $name = $db->querySingle('SELECT name FROM php_s3 WHERE id = 1');
    check($name === 'alice', 'querySingle expected alice');

    $blobRes = $db->query("SELECT X'DEADBEEF' AS b, 'txt' AS t");
    check($blobRes !== false, 'blob query');
    $blobRow = $blobRes->fetchArray(SQLite3::ASSOC);
    check($blobRow !== false && $blobRow['b'] === "\xDE\xAD\xBE\xEF", 'blob content');
    check($blobRes->columnType(0) === SQLite3::BLOB, 'columnType(0) must be SQLite3::BLOB');
    check($blobRes->columnType(1) === SQLite3::TEXT, 'columnType(1) must be SQLite3::TEXT');
    $blobRes->finalize();
    // FIX-08a: SQLite3Stmt outliving SQLite3::close() must not throw in __destruct()
    $dangling = $db->prepare('SELECT 1');
    check($dangling !== false, 'FIX-08a prepare dangling stmt');
    $db->close();
    unset($dangling);
}

// Offline FIX-08a sparse parameter OOM guard
$caughtSparseOom = false;
try {
    \RustSql\WireCodec::normalizeParams([100000 => 'x']);
} catch (\RustSql\Exception) {
    $caughtSparseOom = true;
}
check($caughtSparseOom, 'FIX-08a sparse positional index > 65535 must throw');

// Offline SqlLexer regressions (FIX-05)
check(count(\RustSql\SqlLexer::splitSqlStatements('SELECT create, trigger, begin FROM t; DROP TABLE t')) === 2, 'FIX-05 loose CREATE/TRIGGER/BEGIN');
check(\RustSql\SqlLexer::isReadOnlySql('SELECT create, trigger, begin FROM t; DROP TABLE t') === false, 'FIX-05 readonly bypass blocked');
check(\RustSql\SqlLexer::isReadOnlySql("WITH c AS (SELECT 'abc' AS s) SELECT REPLACE(s, 'a', 'z') FROM c") === true, 'FIX-05 CTE SELECT REPLACE allowed');
check(\RustSql\SqlLexer::isReadOnlySql('WITH c AS (SELECT 1) DELETE FROM t') === false, 'FIX-05 CTE DELETE blocked');
check(\RustSql\SqlLexer::isReadOnlySql('PRAGMA optimize') === false, 'FIX-05 bare mutating PRAGMA blocked');
check(\RustSql\SqlLexer::isReadOnlySql('PRAGMA wal_checkpoint') === false, 'FIX-05 bare wal_checkpoint blocked');
check(\RustSql\SqlLexer::isReadOnlySql('PRAGMA foreign_keys') === true, 'FIX-05 read-setting PRAGMA allowed');
check(\RustSql\SqlLexer::isReadOnlySql('BEGIN DEFERRED') === true, 'FIX-05 BEGIN DEFERRED allowed in readonly');
check(\RustSql\SqlLexer::isReadOnlySql('BEGIN IMMEDIATE') === false, 'FIX-05 BEGIN IMMEDIATE blocked in readonly');

// Offline DsnParser regressions (FIX-06a)
check(\RustSql\DsnParser::redactDsn('  rustsql:root:s3cr3t@127.0.0.1/db?ca_pem=file:///ca.pem') === 'rustsql:root:***@127.0.0.1/db?ca_pem=file:///ca.pem', 'FIX-06a redactDsn trimmed & file://');
check(\RustSql\DsnParser::parse('rustsql://127.0.0.1/db?ca_pem=/tmp/ca.pem')['tlsMode'] === 'require', 'FIX-06a ca_pem implies tls=require');
check(\RustSql\DsnParser::parse('rustsql://127.0.0.1/db?tls=off&ca_pem=/tmp/ca.pem')['tlsMode'] === 'off', 'FIX-06a explicit tls=off honored');

if (class_exists(\PDO::class) && in_array('sqlite', \PDO::getAvailableDrivers(), true)) {
    runPdoSuite('sqlite::memory:', false);
    echo "PHP PDO suite (local sqlite::memory:) PASSED!\n";
}
if (class_exists(\SQLite3::class)) {
    runSqlite3Suite(':memory:', false);
    echo "PHP SQLite3 suite (local :memory:) PASSED!\n";
}

$dsn = getenv('RUSTSQL_TEST_DSN');
if ($dsn !== false && $dsn !== '') {
    runPdoSuite($dsn, true);
    echo "PHP PDO suite (remote rustsql://) PASSED!\n";
    runSqlite3Suite($dsn, true);
    echo "PHP SQLite3 suite (remote rustsql://) PASSED!\n";
} else {
    echo "RUSTSQL_TEST_DSN not set, skipping remote PHP tests.\n";
}
