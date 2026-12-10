#ifndef RUSTSQL_HPP
#define RUSTSQL_HPP

#include "rustsql.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <variant>
#include <vector>

namespace rustsql {

namespace detail {
inline std::string redact_dsn(const std::string &dsn) {
    size_t scheme = dsn.find("://");
    if (scheme == std::string::npos) return dsn;
    size_t auth_start = scheme + 3;
    size_t slash = dsn.find('/', auth_start);
    size_t qmark = dsn.find('?', auth_start);
    size_t hash = dsn.find('#', auth_start);
    size_t auth_end = dsn.size();
    if (slash != std::string::npos && slash < auth_end) auth_end = slash;
    if (qmark != std::string::npos && qmark < auth_end) auth_end = qmark;
    if (hash != std::string::npos && hash < auth_end) auth_end = hash;
    size_t at = dsn.rfind('@', auth_end > 0 ? auth_end - 1 : 0);
    if (at == std::string::npos || at < auth_start) return dsn;
    size_t colon = dsn.find(':', auth_start);
    if (colon == std::string::npos || colon > at) return dsn;
    return dsn.substr(0, colon + 1) + "***" + dsn.substr(at);
}
} // namespace detail

class Error : public std::runtime_error {
public:
    Error(int code, const std::string &msg) : std::runtime_error(msg), code_(code) {}
    int code() const noexcept { return code_; }
private:
    int code_;
};

using Value = std::variant<std::monostate, int64_t, double, std::string, std::vector<uint8_t>>;

class Row {
public:
    Row(std::vector<std::string> cols, std::vector<Value> vals)
        : cols_(std::move(cols)), vals_(std::move(vals)) {}

    size_t size() const noexcept { return vals_.size(); }
    const std::vector<std::string> &columns() const noexcept { return cols_; }
    const Value &operator[](size_t idx) const { return vals_.at(idx); }

    bool is_null(size_t idx) const {
        return std::holds_alternative<std::monostate>(vals_.at(idx));
    }

    template <typename T>
    T get(size_t idx) const {
        const Value &v = vals_.at(idx);
        if constexpr (std::is_same_v<T, Value>) {
            return v;
        } else if constexpr (std::is_same_v<T, int64_t>) {
            if (auto *p = std::get_if<int64_t>(&v)) return *p;
            if (auto *p = std::get_if<double>(&v)) {
                if (!std::isfinite(*p) || *p < -9223372036854775808.0 || *p >= 9223372036854775808.0) {
                    throw Error(RUSTSQL_ERROR, "REAL value out of int64_t range");
                }
                return static_cast<int64_t>(*p);
            }
            throw Error(RUSTSQL_ERROR, "column is not INTEGER");
        } else if constexpr (std::is_same_v<T, int>) {
            int64_t iv = get<int64_t>(idx);
            if (iv < std::numeric_limits<int>::min() || iv > std::numeric_limits<int>::max()) {
                throw Error(RUSTSQL_ERROR, "INTEGER value out of int range");
            }
            return static_cast<int>(iv);
        } else if constexpr (std::is_same_v<T, bool>) {
            if (auto *p = std::get_if<int64_t>(&v)) return *p != 0;
            if (auto *p = std::get_if<double>(&v)) return *p != 0.0;
            throw Error(RUSTSQL_ERROR, "column is not numeric boolean");
        } else if constexpr (std::is_same_v<T, double>) {
            if (auto *p = std::get_if<double>(&v)) return *p;
            if (auto *p = std::get_if<int64_t>(&v)) return static_cast<double>(*p);
            throw Error(RUSTSQL_ERROR, "column is not REAL");
        } else if constexpr (std::is_same_v<T, std::string>) {
            if (auto *p = std::get_if<std::string>(&v)) return *p;
            throw Error(RUSTSQL_ERROR, "column is not TEXT");
        } else if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
            if (auto *p = std::get_if<std::vector<uint8_t>>(&v)) return *p;
            if (auto *p = std::get_if<std::string>(&v)) return std::vector<uint8_t>(p->begin(), p->end());
            throw Error(RUSTSQL_ERROR, "column is not BLOB");
        } else {
            static_assert(!std::is_same_v<T, T>, "Unsupported Row::get<T> type");
        }
    }

    template <typename T>
    std::optional<T> get_optional(size_t idx) const {
        if (is_null(idx)) return std::nullopt;
        return get<T>(idx);
    }

    size_t find_column(std::string_view name) const {
        for (size_t i = 0; i < cols_.size(); ++i) {
            if (cols_[i] == name) return i;
        }
        auto lower = [](std::string_view s) {
            std::string out(s);
            std::transform(out.begin(), out.end(), out.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            return out;
        };
        std::string target = lower(name);
        for (size_t i = 0; i < cols_.size(); ++i) {
            if (lower(cols_[i]) == target) return i;
        }
        throw Error(RUSTSQL_ERROR, "column not found: " + std::string(name));
    }

    bool is_null(std::string_view name) const {
        return is_null(find_column(name));
    }

    template <typename T>
    T get(std::string_view name) const {
        return get<T>(find_column(name));
    }

    template <typename T>
    std::optional<T> get_optional(std::string_view name) const {
        return get_optional<T>(find_column(name));
    }

private:
    std::vector<std::string> cols_;
    std::vector<Value> vals_;
};

class Statement {
public:
    explicit Statement(rustsql_stmt *stmt) : stmt_(stmt) {}
    ~Statement() { if (stmt_) rustsql_finalize(stmt_); }

    Statement(const Statement &) = delete;
    Statement &operator=(const Statement &) = delete;
    Statement(Statement &&o) noexcept : stmt_(o.stmt_) {
        o.stmt_ = nullptr;
    }
    Statement &operator=(Statement &&o) noexcept {
        if (this != &o) {
            if (stmt_) rustsql_finalize(stmt_);
            stmt_ = o.stmt_;
            o.stmt_ = nullptr;
        }
        return *this;
    }

    Statement &set_hint(int hint) {
        check(rustsql_stmt_set_hint(stmt_, hint));
        return *this;
    }

    int parameter_count() const { return rustsql_bind_parameter_count(stmt_); }
    Statement &clear_bindings() { check(rustsql_clear_bindings(stmt_)); return *this; }
    Statement &reset() { check(rustsql_reset(stmt_)); return *this; }

    Statement &bind(int idx, std::nullptr_t) { check(rustsql_bind_null(stmt_, idx)); return *this; }
    Statement &bind(int idx, bool v)         { check(rustsql_bind_int64(stmt_, idx, v ? 1 : 0)); return *this; }
    template <typename T, std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<std::remove_cv_t<T>, bool>, int> = 0>
    Statement &bind(int idx, T v) {
        if constexpr (std::is_unsigned_v<T>) {
            if (v > static_cast<std::make_unsigned_t<int64_t>>(std::numeric_limits<int64_t>::max())) {
                throw Error(RUSTSQL_ERROR, "unsigned integer parameter exceeds int64_t max");
            }
        }
        check(rustsql_bind_int64(stmt_, idx, static_cast<int64_t>(v)));
        return *this;
    }
    template <typename T, std::enable_if_t<std::is_floating_point_v<T>, int> = 0>
    Statement &bind(int idx, T v) {
        check(rustsql_bind_double(stmt_, idx, static_cast<double>(v)));
        return *this;
    }
    Statement &bind(int idx, const char *v)  { check(rustsql_bind_text(stmt_, idx, v, -1)); return *this; }
    Statement &bind(int idx, std::string_view v) {
        if (v.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Error(RUSTSQL_ERROR, "text parameter exceeds int max length");
        }
        const char *ptr = v.empty() ? "" : v.data();
        check(rustsql_bind_text(stmt_, idx, ptr, static_cast<int>(v.size())));
        return *this;
    }
    Statement &bind(int idx, const std::vector<uint8_t> &v) {
        if (v.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Error(RUSTSQL_ERROR, "blob parameter exceeds int max length");
        }
        const void *ptr = v.empty() ? static_cast<const void *>("") : static_cast<const void *>(v.data());
        check(rustsql_bind_blob(stmt_, idx, ptr, static_cast<int>(v.size())));
        return *this;
    }
    template <typename T>
    Statement &bind(int idx, const std::optional<T> &opt) {
        return opt.has_value() ? bind(idx, *opt) : bind(idx, nullptr);
    }

    Statement &bind(const std::string &name, std::nullptr_t) { check(rustsql_bind_named_null(stmt_, name.c_str())); return *this; }
    Statement &bind(const std::string &name, bool v)         { check(rustsql_bind_named_int64(stmt_, name.c_str(), v ? 1 : 0)); return *this; }
    template <typename T, std::enable_if_t<std::is_integral_v<T> && !std::is_same_v<std::remove_cv_t<T>, bool>, int> = 0>
    Statement &bind(const std::string &name, T v) {
        if constexpr (std::is_unsigned_v<T>) {
            if (v > static_cast<std::make_unsigned_t<int64_t>>(std::numeric_limits<int64_t>::max())) {
                throw Error(RUSTSQL_ERROR, "unsigned integer parameter exceeds int64_t max");
            }
        }
        check(rustsql_bind_named_int64(stmt_, name.c_str(), static_cast<int64_t>(v)));
        return *this;
    }
    template <typename T, std::enable_if_t<std::is_floating_point_v<T>, int> = 0>
    Statement &bind(const std::string &name, T v) {
        check(rustsql_bind_named_double(stmt_, name.c_str(), static_cast<double>(v)));
        return *this;
    }
    Statement &bind(const std::string &name, const char *v)  { check(rustsql_bind_named_text(stmt_, name.c_str(), v, -1)); return *this; }
    Statement &bind(const std::string &name, std::string_view v) {
        if (v.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Error(RUSTSQL_ERROR, "text parameter exceeds int max length");
        }
        const char *ptr = v.empty() ? "" : v.data();
        check(rustsql_bind_named_text(stmt_, name.c_str(), ptr, static_cast<int>(v.size())));
        return *this;
    }
    Statement &bind(const std::string &name, const std::vector<uint8_t> &v) {
        if (v.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
            throw Error(RUSTSQL_ERROR, "blob parameter exceeds int max length");
        }
        const void *ptr = v.empty() ? static_cast<const void *>("") : static_cast<const void *>(v.data());
        check(rustsql_bind_named_blob(stmt_, name.c_str(), ptr, static_cast<int>(v.size())));
        return *this;
    }
    template <typename T>
    Statement &bind(const std::string &name, const std::optional<T> &opt) {
        return opt.has_value() ? bind(name, *opt) : bind(name, nullptr);
    }

    bool step() {
        int rc = rustsql_step(stmt_);
        if (rc == RUSTSQL_ROW) return true;
        if (rc == RUSTSQL_DONE) return false;
        throw Error(rc, rustsql_stmt_errmsg(stmt_));
    }

    int64_t execute() {
        bool has_row = step();
        bool has_cols = rustsql_column_count(stmt_) > 0;
        if (has_row || has_cols) {
            (void)rustsql_reset(stmt_);
            return 0;
        }
        rustsql_conn *c = rustsql_stmt_conn(stmt_);
        return c ? rustsql_changes(c) : 0;
    }

    std::vector<Row> query_all() {
        std::vector<Row> out;
        while (step()) {
            int n = rustsql_column_count(stmt_);
            std::vector<std::string> cols;
            std::vector<Value> vals;
            cols.reserve(static_cast<size_t>(n));
            vals.reserve(static_cast<size_t>(n));
            for (int i = 0; i < n; ++i) {
                const char *cname = rustsql_column_name(stmt_, i);
                cols.emplace_back(cname ? cname : "");
                switch (rustsql_column_type(stmt_, i)) {
                    case RUSTSQL_INTEGER:
                        vals.emplace_back(rustsql_column_int64(stmt_, i));
                        break;
                    case RUSTSQL_FLOAT:
                        vals.emplace_back(rustsql_column_double(stmt_, i));
                        break;
                    case RUSTSQL_TEXT: {
                        const char *t = rustsql_column_text(stmt_, i);
                        int len = rustsql_column_bytes(stmt_, i);
                        vals.emplace_back(std::string(t ? t : "", static_cast<size_t>(len)));
                        break;
                    }
                    case RUSTSQL_BLOB: {
                        const uint8_t *b = static_cast<const uint8_t *>(rustsql_column_blob(stmt_, i));
                        int len = rustsql_column_bytes(stmt_, i);
                        vals.emplace_back((b && len > 0) ? std::vector<uint8_t>(b, b + len) : std::vector<uint8_t>{});
                        break;
                    }
                    default:
                        vals.emplace_back(std::monostate{});
                        break;
                }
            }
            out.emplace_back(std::move(cols), std::move(vals));
        }
        return out;
    }

    int column_count() const { return rustsql_column_count(stmt_); }
    std::string column_name(int col) const { const char *s = rustsql_column_name(stmt_, col); return s ? s : ""; }
    std::string column_decltype(int col) const { const char *s = rustsql_column_decltype(stmt_, col); return s ? s : ""; }

private:
    void check(int rc) const {
        if (rc != RUSTSQL_OK) throw Error(rc, rustsql_stmt_errmsg(stmt_));
    }

    rustsql_stmt *stmt_;
};

class Connection;

class Savepoint {
public:
    Savepoint(rustsql_conn *conn, std::string name) : conn_(conn), name_(std::move(name)), active_(true) {
        int rc = rustsql_savepoint(conn_, name_.c_str());
        if (rc != RUSTSQL_OK) {
            active_ = false;
            throw Error(rc, rustsql_errmsg(conn_));
        }
    }
    ~Savepoint() {
        if (active_ && conn_) {
            (void)rustsql_rollback_to_savepoint(conn_, name_.c_str());
            (void)rustsql_release_savepoint(conn_, name_.c_str());
        }
    }
    Savepoint(const Savepoint &) = delete;
    Savepoint &operator=(const Savepoint &) = delete;
    Savepoint(Savepoint &&o) noexcept : conn_(o.conn_), name_(std::move(o.name_)), active_(o.active_) {
        o.conn_ = nullptr;
        o.active_ = false;
    }
    Savepoint &operator=(Savepoint &&o) noexcept {
        if (this != &o) {
            if (active_ && conn_) {
                (void)rustsql_rollback_to_savepoint(conn_, name_.c_str());
                (void)rustsql_release_savepoint(conn_, name_.c_str());
            }
            conn_ = o.conn_;
            name_ = std::move(o.name_);
            active_ = o.active_;
            o.conn_ = nullptr;
            o.active_ = false;
        }
        return *this;
    }

    void commit() {
        if (!active_ || !conn_) return;
        int rc = rustsql_release_savepoint(conn_, name_.c_str());
        if (rc != RUSTSQL_OK) throw Error(rc, rustsql_errmsg(conn_));
        active_ = false;
    }
    void rollback() {
        if (!active_ || !conn_) return;
        active_ = false;
        int rc = rustsql_rollback_to_savepoint(conn_, name_.c_str());
        if (rc != RUSTSQL_OK) {
            std::string err = rustsql_errmsg(conn_);
            (void)rustsql_release_savepoint(conn_, name_.c_str());
            throw Error(rc, err);
        }
        int rel_rc = rustsql_release_savepoint(conn_, name_.c_str());
        if (rel_rc != RUSTSQL_OK) {
            throw Error(rel_rc, rustsql_errmsg(conn_));
        }
    }
private:
    rustsql_conn *conn_;
    std::string name_;
    bool active_;
};

class Transaction {
public:
    Transaction(rustsql_conn *conn, bool immediate) : conn_(conn), active_(true) {
        int rc = immediate ? rustsql_begin_immediate(conn_) : rustsql_begin(conn_);
        if (rc != RUSTSQL_OK) {
            active_ = false;
            throw Error(rc, rustsql_errmsg(conn_));
        }
    }
    ~Transaction() {
        if (active_ && conn_) (void)rustsql_rollback(conn_);
    }
    Transaction(const Transaction &) = delete;
    Transaction &operator=(const Transaction &) = delete;
    Transaction(Transaction &&o) noexcept : conn_(o.conn_), active_(o.active_) {
        o.conn_ = nullptr;
        o.active_ = false;
    }
    Transaction &operator=(Transaction &&o) noexcept {
        if (this != &o) {
            if (active_ && conn_) (void)rustsql_rollback(conn_);
            conn_ = o.conn_;
            active_ = o.active_;
            o.conn_ = nullptr;
            o.active_ = false;
        }
        return *this;
    }

    Savepoint savepoint(std::string name) { return Savepoint(conn_, std::move(name)); }

    void commit() {
        if (!active_ || !conn_) return;
        int rc = rustsql_commit(conn_);
        if (rc != RUSTSQL_OK) throw Error(rc, rustsql_errmsg(conn_));
        active_ = false;
    }
    void rollback() {
        if (!active_ || !conn_) return;
        active_ = false;
        int rc = rustsql_rollback(conn_);
        if (rc != RUSTSQL_OK) throw Error(rc, rustsql_errmsg(conn_));
    }
private:
    rustsql_conn *conn_;
    bool active_;
};

class Connection {
public:
    explicit Connection(const std::string &dsn) {
        char errbuf[512] = {0};
        int rc = rustsql_open_ex(dsn.c_str(), &conn_, errbuf, sizeof(errbuf));
        if (rc != RUSTSQL_OK) {
            std::string msg = "rustsql_open failed for " + detail::redact_dsn(dsn);
            if (errbuf[0] != '\0') msg += ": " + std::string(errbuf);
            throw Error(rc, msg);
        }
    }

    Connection(const std::string &dsn, const std::string &ca_pem_path, bool verify_peer = true) {
        char errbuf[512] = {0};
        int rc = rustsql_open_tls_ex(
            dsn.c_str(),
            ca_pem_path.empty() ? nullptr : ca_pem_path.c_str(),
            verify_peer ? 1 : 0,
            &conn_,
            errbuf,
            sizeof(errbuf)
        );
        if (rc != RUSTSQL_OK) {
            std::string msg = "rustsql_open_tls failed for " + detail::redact_dsn(dsn);
            if (errbuf[0] != '\0') msg += ": " + std::string(errbuf);
            throw Error(rc, msg);
        }
    }

    ~Connection() { if (conn_) rustsql_close(conn_); }

    Connection(const Connection &) = delete;
    Connection &operator=(const Connection &) = delete;
    Connection(Connection &&o) noexcept : conn_(o.conn_) { o.conn_ = nullptr; }
    Connection &operator=(Connection &&o) noexcept {
        if (this != &o) {
            if (conn_) rustsql_close(conn_);
            conn_ = o.conn_;
            o.conn_ = nullptr;
        }
        return *this;
    }

    void ping() { check(rustsql_ping(conn_)); }
    void use_database(const std::string &db) { check(rustsql_use_database(conn_, db.c_str())); }

    int64_t exec(const std::string &sql) {
        int64_t affected = 0;
        check(rustsql_exec(conn_, sql.c_str(), &affected, nullptr));
        return affected;
    }

    Statement prepare(const std::string &sql) {
        rustsql_stmt *s = nullptr;
        check(rustsql_prepare(conn_, sql.c_str(), &s));
        return Statement(s);
    }

    std::vector<Row> query(const std::string &sql) {
        return prepare(sql).query_all();
    }

    Transaction begin()           { return Transaction(conn_, false); }
    Transaction begin_immediate() { return Transaction(conn_, true); }

    std::vector<uint8_t> serialize() {
        uint8_t *raw = nullptr;
        size_t len = 0;
        check(rustsql_serialize(conn_, &raw, &len));
        std::unique_ptr<uint8_t, decltype(&rustsql_free)> guard(raw, &rustsql_free);
        return (raw && len > 0) ? std::vector<uint8_t>(raw, raw + len) : std::vector<uint8_t>{};
    }

    void backup(const std::string &dest_path) {
        check(rustsql_backup(conn_, dest_path.c_str()));
    }

    uint64_t    session_id() const       { return rustsql_session_id(conn_); }
    std::string database() const         { return rustsql_database(conn_); }
    std::string last_engine() const      { return rustsql_last_engine(conn_); }
    uint64_t    last_elapsed_us() const  { return rustsql_last_elapsed_us(conn_); }
    int64_t     changes() const          { return rustsql_changes(conn_); }
    int64_t     total_changes() const    { return rustsql_total_changes(conn_); }
    int64_t     last_insert_rowid() const { return rustsql_last_insert_rowid(conn_); }
    bool        in_transaction() const   { return rustsql_in_transaction(conn_) != 0; }
    rustsql_conn *raw() const noexcept   { return conn_; }

private:
    void check(int rc) const {
        if (rc != RUSTSQL_OK) throw Error(rc, rustsql_errmsg(conn_));
    }

    rustsql_conn *conn_ = nullptr;
};

} // namespace rustsql

#endif // RUSTSQL_HPP
