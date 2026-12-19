package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.Map;
import java.util.UUID;

import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.FlywayException;
import org.hibernate.cfg.AvailableSettings;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.orm.jpa.LocalContainerEntityManagerFactoryBean;
import org.springframework.orm.jpa.vendor.HibernateJpaVendorAdapter;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import jakarta.persistence.EntityManagerFactory;

@EnabledIfEnvironmentVariable(named = "POSTGRES_TEST_JDBC_URL", matches = ".+")
class PostgresMigrationCompatibilityTest {

    private final BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Test
    void migratesLegacySchemaPreservingUsersBcryptHashesTokensSequencesAndHibernateValidation() throws Exception {
        String schema = "legacy_ok_" + UUID.randomUUID().toString().replace("-", "");
        String jdbcUrl = System.getenv("POSTGRES_TEST_JDBC_URL");
        String username = System.getenv("POSTGRES_TEST_USERNAME");
        String password = System.getenv("POSTGRES_TEST_PASSWORD");

        String originalHash = passwordEncoder.encode("LegacyPass123!");

        try (Connection conn = DriverManager.getConnection(jdbcUrl, username, password)) {
            exec(conn, "CREATE SCHEMA " + schema);
            try {
                exec(conn, "SET search_path TO " + schema);
                createLegacyMainSchema(conn);

                // Seed legacy rows using Hibernate's original sequence allocation pattern
                long userSeq1 = queryLong(conn, "SELECT nextval('app_user_seq')");
                long tokenSeq1 = queryLong(conn, "SELECT nextval('token_seq')");
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO app_user (id, username, password, role) VALUES (?, ?, ?, ?)")) {
                    ps.setInt(1, (int) userSeq1);
                    ps.setString(2, "legacy_alice");
                    ps.setString(3, originalHash);
                    ps.setString(4, "USER");
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO token (id, token, expired, revoked, token_type, app_user_id) VALUES (?, ?, ?, ?, ?, ?)")) {
                    ps.setLong(1, tokenSeq1);
                    ps.setString(2, "legacy-raw-jwt-token");
                    ps.setBoolean(3, false);
                    ps.setBoolean(4, false);
                    ps.setString(5, "BEARER");
                    ps.setInt(6, (int) userSeq1);
                    ps.executeUpdate();
                }

                long userSeqBefore = queryLong(conn, "SELECT last_value FROM app_user_seq");
                long tokenSeqBefore = queryLong(conn, "SELECT last_value FROM token_seq");

                Flyway flyway = Flyway.configure()
                        .dataSource(jdbcUrl, username, password)
                        .schemas(schema)
                        .defaultSchema(schema)
                        .baselineOnMigrate(true)
                        .baselineVersion("0")
                        .locations("classpath:db/migration")
                        .load();
                var migrateResult = flyway.migrate();
                assertThat(migrateResult.migrationsExecuted).isEqualTo(2);

                // Existing app_user row & BCrypt hash preserved
                try (Statement st = conn.createStatement();
                     ResultSet rs = st.executeQuery("SELECT id, username, password, role FROM app_user")) {
                    assertThat(rs.next()).isTrue();
                    assertThat(rs.getInt("id")).isEqualTo((int) userSeq1);
                    assertThat(rs.getString("username")).isEqualTo("legacy_alice");
                    assertThat(rs.getString("password")).isEqualTo(originalHash);
                    assertThat(passwordEncoder.matches("LegacyPass123!", rs.getString("password"))).isTrue();
                    assertThat(rs.getString("role")).isEqualTo("USER");
                    assertThat(rs.next()).isFalse();
                }

                // Existing token row preserved with safe default token_category = 'ACCESS'
                try (Statement st = conn.createStatement();
                     ResultSet rs = st.executeQuery(
                             "SELECT id, token, token_category, token_hash, jti, family_id, expired, revoked, token_type, app_user_id FROM token")) {
                    assertThat(rs.next()).isTrue();
                    assertThat(rs.getLong("id")).isEqualTo(tokenSeq1);
                    assertThat(rs.getString("token")).isEqualTo("legacy-raw-jwt-token");
                    assertThat(rs.getString("token_category")).isEqualTo("ACCESS");
                    assertThat(rs.getString("token_hash")).isNull();
                    assertThat(rs.getString("jti")).isNull();
                    assertThat(rs.getString("family_id")).isNull();
                    assertThat(rs.getBoolean("expired")).isFalse();
                    assertThat(rs.getBoolean("revoked")).isFalse();
                    assertThat(rs.getString("token_type")).isEqualTo("BEARER");
                    assertThat(rs.getInt("app_user_id")).isEqualTo((int) userSeq1);
                    assertThat(rs.next()).isFalse();
                }

                // Sequence values preserved and post-migration inserts do not collide
                assertThat(queryLong(conn, "SELECT last_value FROM app_user_seq")).isEqualTo(userSeqBefore);
                assertThat(queryLong(conn, "SELECT last_value FROM token_seq")).isEqualTo(tokenSeqBefore);

                long newUserId = queryLong(conn, "SELECT nextval('app_user_seq')");
                long newTokenId = queryLong(conn, "SELECT nextval('token_seq')");
                assertThat(newUserId).isGreaterThan(userSeq1);
                assertThat(newTokenId).isGreaterThan(tokenSeq1);
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO app_user (id, username, password, role) VALUES (?, ?, ?, ?)")) {
                    ps.setInt(1, (int) newUserId);
                    ps.setString(2, "post_migration_bob");
                    ps.setString(3, passwordEncoder.encode("NewPass123!"));
                    ps.setString(4, "USER");
                    ps.executeUpdate();
                }
                try (PreparedStatement ps = conn.prepareStatement(
                        "INSERT INTO token (id, token_category, token_hash, expired, revoked, token_type, app_user_id) VALUES (?, ?, ?, ?, ?, ?, ?)")) {
                    ps.setLong(1, newTokenId);
                    ps.setString(2, "REFRESH");
                    ps.setString(3, "a".repeat(64));
                    ps.setBoolean(4, false);
                    ps.setBoolean(5, false);
                    ps.setString(6, "BEARER");
                    ps.setInt(7, (int) newUserId);
                    ps.executeUpdate();
                }

                // Hibernate ddl-auto=validate must pass against the migrated legacy PostgreSQL schema
                validateHibernateSchema(conn, schema);
            } finally {
                exec(conn, "DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }

    @Test
    void migrationFailsFastWithoutDeletingRowsWhenDuplicateUsernamesExist() throws Exception {
        String schema = "legacy_dup_" + UUID.randomUUID().toString().replace("-", "");
        String jdbcUrl = System.getenv("POSTGRES_TEST_JDBC_URL");
        String username = System.getenv("POSTGRES_TEST_USERNAME");
        String password = System.getenv("POSTGRES_TEST_PASSWORD");

        try (Connection conn = DriverManager.getConnection(jdbcUrl, username, password)) {
            exec(conn, "CREATE SCHEMA " + schema);
            try {
                exec(conn, "SET search_path TO " + schema);
                createLegacyMainSchema(conn);

                exec(conn, "INSERT INTO app_user (id, username, password, role) VALUES (1, 'dup_user', 'hash1', 'USER')");
                exec(conn, "INSERT INTO app_user (id, username, password, role) VALUES (2, 'dup_user', 'hash2', 'USER')");

                Flyway flyway = Flyway.configure()
                        .dataSource(jdbcUrl, username, password)
                        .schemas(schema)
                        .defaultSchema(schema)
                        .baselineOnMigrate(true)
                        .baselineVersion("0")
                        .locations("classpath:db/migration")
                        .load();

                assertThatThrownBy(flyway::migrate)
                        .isInstanceOf(FlywayException.class)
                        .hasMessageContaining("uk_app_user_username");

                // Both pre-existing duplicate rows must remain completely intact (no silent deletion)
                assertThat(queryLong(conn, "SELECT count(*) FROM app_user WHERE username = 'dup_user'"))
                        .isEqualTo(2L);
            } finally {
                exec(conn, "DROP SCHEMA IF EXISTS " + schema + " CASCADE");
            }
        }
    }

    private void createLegacyMainSchema(Connection conn) throws Exception {
        exec(conn, "CREATE SEQUENCE app_user_seq START WITH 1 INCREMENT BY 50");
        exec(conn, "CREATE SEQUENCE token_seq START WITH 1 INCREMENT BY 50");
        exec(conn, """
                CREATE TABLE app_user (
                    id INTEGER NOT NULL,
                    username VARCHAR(255),
                    password VARCHAR(255),
                    role VARCHAR(255),
                    PRIMARY KEY (id)
                )
                """);
        exec(conn, """
                CREATE TABLE token (
                    id BIGINT NOT NULL,
                    token VARCHAR(255),
                    expired BOOLEAN NOT NULL,
                    revoked BOOLEAN NOT NULL,
                    token_type VARCHAR(255),
                    app_user_id INTEGER REFERENCES app_user (id),
                    PRIMARY KEY (id)
                )
                """);
    }

    private void validateHibernateSchema(Connection conn, String schema) {
        LocalContainerEntityManagerFactoryBean factoryBean = new LocalContainerEntityManagerFactoryBean();
        factoryBean.setDataSource(new SingleConnectionDataSource(conn, true));
        factoryBean.setPackagesToScan("com.security.jwt.models");
        factoryBean.setJpaVendorAdapter(new HibernateJpaVendorAdapter());
        factoryBean.setJpaPropertyMap(Map.of(
                AvailableSettings.HBM2DDL_AUTO, "validate",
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
}
