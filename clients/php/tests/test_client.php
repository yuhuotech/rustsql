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

    // Named params + FETCH_ASSOC + FETCH_OBJ + FETCH_KEY_PAIR
    $q = $pdo->prepare('SELECT region, COUNT(*) AS cnt FROM php_orders WHERE id <= :max_id GROUP BY region ORDER BY region');
    $q->bindValue(':max_id', 30, PDO::PARAM_INT);
    $q->execute();
    $pairs = $q->fetchAll(PDO::FETCH_KEY_PAIR);
    check(($pairs['APAC'] ?? 0) == 15 && ($pairs['EMEA'] ?? 0) == 15, 'FETCH_KEY_PAIR aggregation');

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
    }

    $pdo->close();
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
    $db->close();
}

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
