#include "rustsql.hpp"

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

#define CHECK(cond) do { if (!(cond)) { std::cerr << "CHECK FAILED at " << __FILE__ << ":" << __LINE__ << ": " #cond "\n"; return 1; } } while (0)

int main() {
    const char *dsn = std::getenv("RUSTSQL_TEST_DSN");
    if (!dsn || !*dsn) {
        std::cout << "RUSTSQL_TEST_DSN not set, skipping C++17 test\n";
        return 0;
    }

    rustsql::Connection conn(dsn);
    conn.ping();
    CHECK(conn.database() == "default");

    conn.exec("DROP TABLE IF EXISTS cpp_users");
    conn.exec("CREATE TABLE cpp_users (id INTEGER PRIMARY KEY, name TEXT, score REAL, tag BLOB)");

    // 1. RAII Transaction auto-rollback on scope exit without commit()
    {
        auto tx = conn.begin_immediate();
        conn.prepare("INSERT INTO cpp_users VALUES (?, ?, ?, ?)")
            .bind(1, 999)
            .bind(2, "aborted_tx")
            .bind(3, 0.0)
            .bind(4, nullptr)
            .execute();
    }
    CHECK(conn.query("SELECT COUNT(*) FROM cpp_users WHERE id = 999")[0].get<int64_t>(0) == 0);

    // 2. RAII Transaction commit + RAII Savepoint drop auto-rollback
    {
        auto tx = conn.begin();
        auto stmt = conn.prepare("INSERT INTO cpp_users VALUES (?, ?, ?, ?)");
        std::vector<uint8_t> bin = {0x01, 0x02, 0x03};
        for (int i = 1; i <= 20; ++i) {
            stmt.reset()
                .clear_bindings()
                .bind(1, i)
                .bind(2, std::string("user_") + std::to_string(i))
                .bind(3, i * 10.5)
                .bind(4, bin)
                .execute();
        }
        {
            auto sp = tx.savepoint("cpp_sp_drop");
            stmt.reset()
                .clear_bindings()
                .bind(1, 888)
                .bind(2, "aborted_sp")
                .bind(3, 1.0)
                .bind(4, std::optional<std::string>{})
                .execute();
            // dropped without commit -> auto rollback savepoint
        }
        tx.commit();
    }

    // 3. Query + Row::get<T>(name) + OLAP check
    auto olap = conn.prepare("SELECT COUNT(*) AS cnt, SUM(score) AS total FROM cpp_users")
                    .set_hint(RUSTSQL_HINT_OLAP)
                    .query_all();
    CHECK(conn.last_engine() == "OLAP");
    CHECK(olap.size() == 1);
    CHECK(olap[0].get<int64_t>("CNT") == 20);
    CHECK(olap[0].get<double>("total") > 2000.0);

    // 4. Online serialize()
    auto snap = conn.serialize();
    CHECK(snap.size() > 100 && std::memcmp(snap.data(), "SQLite format 3\0", 16) == 0);

    // 4b. Regression: DSN redaction on error, empty string_view / vector bind as empty not NULL, named const char* & optional
    {
        bool caught = false;
        try {
            rustsql::Connection bad("rustsql://root:supersecretpw@127.0.0.1:1/default?tls=bogus");
        } catch (const rustsql::Error &e) {
            caught = true;
            std::string msg(e.what());
            CHECK(msg.find("supersecretpw") == std::string::npos);
            CHECK(msg.find("invalid tls mode") != std::string::npos);
        }
        CHECK(caught);

        // Round 2: cross-platform arithmetic bind templates (long, size_t, uint32_t, float, short)
        long lv = 123L;
        size_t szv = 456u;
        uint32_t u32v = 789u;
        float fv = 0.5f;
        short sv = -7;
        auto ar = conn.prepare("SELECT ?, ?, ?, ?, ?")
                      .bind(1, lv)
                      .bind(2, szv)
                      .bind(3, u32v)
                      .bind(4, fv)
                      .bind(5, sv)
                      .query_all();
        CHECK(ar.size() == 1);
        CHECK(ar[0].get<int64_t>(0) == 123);
        CHECK(ar[0].get<int>(1) == 456);
        CHECK(ar[0].get<int>(2) == 789);
        CHECK(ar[0].get<bool>(3) == true); // 0.5 must be true, not truncated to 0
        CHECK(ar[0].get<int>(4) == -7);

        // Round 2: Row::get<int> overflow & Row::get<int64_t> REAL range guard + get_optional/is_null by name
        auto ov = conn.query("SELECT 3000000000 AS big_i, 1e30 AS huge_f, 0.0 AS zero_f, NULL AS nul_col");
        CHECK(ov[0].get<bool>("zero_f") == false);
        CHECK(ov[0].is_null("nul_col"));
        CHECK(!ov[0].get_optional<int>("nul_col").has_value());
        CHECK(ov[0].get_optional<int64_t>("big_i") == 3000000000LL);
        bool int_overflow = false;
        try { (void)ov[0].get<int>("big_i"); } catch (const rustsql::Error &) { int_overflow = true; }
        CHECK(int_overflow);
        bool f64_overflow = false;
        try { (void)ov[0].get<int64_t>("huge_f"); } catch (const rustsql::Error &) { f64_overflow = true; }
        CHECK(f64_overflow);

        // Round 2: Transaction & Savepoint & Statement move semantics
        {
            auto tx1 = conn.begin();
            rustsql::Transaction tx2 = std::move(tx1);
            auto sp1 = tx2.savepoint("mv_sp");
            rustsql::Savepoint sp2 = std::move(sp1);
            sp2.rollback();
            auto st1 = conn.prepare("SELECT 42");
            rustsql::Statement st2 = std::move(st1);
            CHECK(st2.query_all()[0].get<int>(0) == 42);
            tx2.commit();
        }

        std::string_view empty_sv{};
        std::vector<uint8_t> empty_blob{};
        auto r = conn.prepare("SELECT typeof(?), typeof(?)")
                     .bind(1, empty_sv)
                     .bind(2, empty_blob)
                     .query_all();
        CHECK(r.size() == 1);
        CHECK(r[0].get<std::string>(0) == "text");
        CHECK(r[0].get<std::string>(1) == "blob");

        auto nr = conn.prepare("SELECT :s, :b, :o")
                      .bind("s", "hello")
                      .bind("b", true)
                      .bind("o", std::optional<int>{})
                      .query_all();
        CHECK(nr.size() == 1);
        CHECK(nr[0].get<std::string>(0) == "hello");
        CHECK(nr[0].get<bool>(1) == true);
        CHECK(nr[0].is_null(2));

        // FIX-04: Statement::execute() on SELECT (non-empty and empty) must reset and return 0, not stale changes()
        CHECK(conn.prepare("INSERT INTO cpp_users VALUES (777, 'tmp', 1.0, NULL)").execute() == 1);
        CHECK(conn.prepare("SELECT 1").execute() == 0);
        CHECK(conn.prepare("SELECT * FROM cpp_users WHERE id = -999").execute() == 0);
        CHECK(conn.prepare("DELETE FROM cpp_users WHERE id = 777").execute() == 1);

        // FIX-04: Statement outliving its Connection must fail cleanly with Error, never heap-use-after-free
        {
            auto dangling_stmt = [&]() {
                rustsql::Connection ephemeral(dsn);
                return ephemeral.prepare("SELECT 1");
            }();
            bool caught_closed = false;
            try {
                (void)dangling_stmt.step();
            } catch (const rustsql::Error &e) {
                caught_closed = true;
                CHECK(e.code() == RUSTSQL_MISUSE);
            }
            CHECK(caught_closed);
        }
    }

    // 5. Real CA-verified TLS connection
    const char *tls_dsn = std::getenv("RUSTSQL_TEST_TLS_DSN");
    const char *ca_pem = std::getenv("RUSTSQL_TEST_CA_PEM");
    if (tls_dsn && *tls_dsn) {
        rustsql::Connection tconn(tls_dsn, ca_pem ? ca_pem : "", true);
        auto rows = tconn.query("SELECT 2026 AS yr");
        CHECK(rows.size() == 1 && rows[0].get<int>("yr") == 2026);
        std::cout << "C++17 OpenSSL CA-verified TLS PASSED!\n";
    }

    std::cout << "Exhaustive C++17 RustSQL RAII SDK suite PASSED!\n";
    return 0;
}
