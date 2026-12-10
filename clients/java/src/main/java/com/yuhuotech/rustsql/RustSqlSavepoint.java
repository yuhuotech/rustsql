package com.yuhuotech.rustsql;

import java.sql.SQLException;
import java.sql.Savepoint;

/**
 * JDBC {@link Savepoint} mapped directly to SQLite {@code SAVEPOINT}.
 */
final class RustSqlSavepoint implements Savepoint {
    private final int id;
    private final String name;
    private final boolean named;

    RustSqlSavepoint(int id) {
        this.id = id;
        this.name = "rustsql_sp_" + id;
        this.named = false;
    }

    RustSqlSavepoint(String name) {
        this.id = 0;
        this.name = name;
        this.named = true;
    }

    String internalName() {
        return name;
    }

    @Override
    public int getSavepointId() throws SQLException {
        if (named) {
            throw new SQLException("Named savepoint does not have a savepoint ID");
        }
        return id;
    }

    @Override
    public String getSavepointName() throws SQLException {
        if (!named) {
            throw new SQLException("Unnamed savepoint does not have a savepoint name");
        }
        return name;
    }
}
