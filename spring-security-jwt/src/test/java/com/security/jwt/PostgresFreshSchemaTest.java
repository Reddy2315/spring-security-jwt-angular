package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import org.hibernate.cfg.AvailableSettings;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import jakarta.persistence.EntityManagerFactory;

@EnabledIfEnvironmentVariable(named = "POSTGRES_TEST_JDBC_URL", matches = ".+")
class PostgresFreshSchemaTest {

    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Test
    void hibernateCreatesFreshSchemaPreservesDataAcrossRestartAndPassesValidation() throws Exception {
        // Use an isolated temporary database rather than a second schema in the shared test DB:
        // Hibernate 7's PostgreSQLDialect queries information_schema.sequences across all schemas
        // and matches sequence names unqualified, so existing public.app_user_seq / public.token_seq
        // from PostgresIntegrationTest would otherwise hide missing sequences in a sibling schema.
        String freshDb = "fresh_jpa_" + UUID.randomUUID().toString().replace("-", "");
        String schema = "public";
        String jdbcUrl = System.getenv("POSTGRES_TEST_JDBC_URL");
        String freshJdbcUrl = replaceDatabaseName(jdbcUrl, freshDb);
        String username = System.getenv("POSTGRES_TEST_USERNAME");
        String password = System.getenv("POSTGRES_TEST_PASSWORD");

        String bcryptHash = passwordEncoder.encode("FreshPass123!");

        try (Connection adminConn = DriverManager.getConnection(jdbcUrl, username, password)) {
            exec(adminConn, "CREATE DATABASE " + freshDb);
            try {
                try (Connection conn = DriverManager.getConnection(freshJdbcUrl, username, password)) {
                    // First boot with ddl-auto=update (dev strategy): creates tables, sequences, constraints, indexes.
                    runHibernate(conn, schema, "update");

                    // Confirm tables and sequences exist
                    assertThat(querySet(conn,
                            "SELECT table_name FROM information_schema.tables WHERE table_schema = '" + schema + "'"))
                            .contains("app_user", "token");
                    assertThat(querySet(conn,
                            "SELECT sequence_name FROM information_schema.sequences WHERE sequence_schema = '" + schema + "'"))
                            .contains("app_user_seq", "token_seq");

                    // Confirm unique constraint and all performance indexes exist
                    assertThat(querySet(conn,
                            "SELECT indexname FROM pg_indexes WHERE schemaname = '" + schema + "'"))
                            .contains(
                                    "uk_app_user_username",
                                    "idx_token_hash",
                                    "idx_token_jti",
                                    "idx_token_family_id",
                                    "idx_token_user_id",
                                    "idx_token_expires_at");

                    // Verify IDs generated cleanly from sequences and BCrypt hash stored verbatim
                    long userId = queryLong(conn, "SELECT nextval('app_user_seq')");
                    long tokenId = queryLong(conn, "SELECT nextval('token_seq')");
                    try (PreparedStatement ps = conn.prepareStatement(
                            "INSERT INTO app_user (id, username, password, role) VALUES (?, ?, ?, ?)")) {
                        ps.setInt(1, (int) userId);
                        ps.setString(2, "fresh_alice");
                        ps.setString(3, bcryptHash);
                        ps.setString(4, "USER");
                        ps.executeUpdate();
                    }
                    try (PreparedStatement ps = conn.prepareStatement(
                            "INSERT INTO token (id, token_category, token_hash, expired, revoked, token_type, app_user_id) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                        ps.setLong(1, tokenId);
                        ps.setString(2, "REFRESH");
                        ps.setString(3, "b".repeat(64));
                        ps.setBoolean(4, false);
                        ps.setBoolean(5, false);
                        ps.setString(6, "BEARER");
                        ps.setInt(7, (int) userId);
                        ps.executeUpdate();
                    }

                    // Duplicate username rejected by unique constraint
                    assertThatThrownBy(() -> {
                        try (PreparedStatement ps = conn.prepareStatement(
                                "INSERT INTO app_user (id, username, password, role) VALUES (?, ?, ?, ?)")) {
                            ps.setInt(1, (int) queryLong(conn, "SELECT nextval('app_user_seq')"));
                            ps.setString(2, "fresh_alice");
                            ps.setString(3, bcryptHash);
                            ps.setString(4, "USER");
                            ps.executeUpdate();
                        }
                    }).isInstanceOf(SQLException.class);

                    // Simulated restart with ddl-auto=update must preserve existing rows
                    runHibernate(conn, schema, "update");
                    assertThat(queryLong(conn, "SELECT count(*) FROM app_user WHERE username = 'fresh_alice'"))
                            .isEqualTo(1L);
                    assertThat(queryLong(conn, "SELECT count(*) FROM token WHERE id = " + tokenId))
                            .isEqualTo(1L);

                    // Production validation mode (ddl-auto=validate) must pass cleanly against the created schema
                    runHibernate(conn, schema, "validate");
                }
            } finally {
                exec(adminConn, "DROP DATABASE IF EXISTS " + freshDb + " WITH (FORCE)");
            }
        }
    }

    private String replaceDatabaseName(String jdbcUrl, String newDatabase) {
        int queryIdx = jdbcUrl.indexOf('?');
        String base = queryIdx >= 0 ? jdbcUrl.substring(0, queryIdx) : jdbcUrl;
        String query = queryIdx >= 0 ? jdbcUrl.substring(queryIdx) : "";
        int lastSlash = base.lastIndexOf('/');
        assertThat(lastSlash)
                .as("JDBC URL must contain a database path segment")
                .isGreaterThan("jdbc:postgresql://".length() - 1);
        return base.substring(0, lastSlash + 1) + newDatabase + query;
    }

    private void runHibernate(Connection conn, String schema, String ddlAuto) {
        LocalContainerEntityManagerFactoryBean factoryBean = new LocalContainerEntityManagerFactoryBean();
        factoryBean.setDataSource(new SingleConnectionDataSource(conn, true));
        factoryBean.setPackagesToScan("com.security.jwt.models");
        factoryBean.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        factoryBean.setJpaPropertyMap(Map.of(
                AvailableSettings.HBM2DDL_AUTO, ddlAuto,
                AvailableSettings.DEFAULT_SCHEMA, schema));
        factoryBean.afterPropertiesSet();
        EntityManagerFactory emf = factoryBean.getObject();
        try {
            assertThat(emf).isNotNull();
        } finally {
            factoryBean.destroy();
        }
    }

    private void exec(Connection conn, String sql) throws Exception {
        try (Statement st = conn.createStatement()) {
            st.execute(sql);
        }
    }

    private long queryLong(Connection conn, String sql) throws Exception {
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            assertThat(rs.next()).isTrue();
            return rs.getLong(1);
        }
    }

    private Set<String> querySet(Connection conn, String sql) throws Exception {
        Set<String> values = new java.util.HashSet<>();
        try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                values.add(rs.getString(1));
            }
        }
        return values;
    }
}
