package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import javax.sql.DataSource;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.security.jwt.models.auth.Role;
import com.security.jwt.models.auth.User;
import com.security.jwt.models.token.Token;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.repository.TokenRepository;
import com.security.jwt.repository.UserRepository;
import com.security.jwt.services.TokenHashService;

import jakarta.servlet.http.Cookie;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test-postgres")
@EnabledIfEnvironmentVariable(named = "POSTGRES_TEST_JDBC_URL", matches = ".+")
class PostgresIntegrationTest {

    @Autowired
    private DataSource dataSource;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private TokenHashService tokenHashService;

    @BeforeEach
    void cleanDatabase() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void runsAgainstActualPostgreSqlWithReadCommittedIsolation() throws Exception {
        try (Connection connection = dataSource.getConnection()) {
            DatabaseMetaData metaData = connection.getMetaData();
            assertThat(metaData.getDatabaseProductName()).isEqualTo("PostgreSQL");
            assertThat(connection.getTransactionIsolation()).isEqualTo(Connection.TRANSACTION_READ_COMMITTED);
        }
    }

    @Test
    void concurrentRefreshTokenRotationAllowsOnlyOneWinnerAndRevokesFamily() throws Exception {
        CsrfPair csrf = fetchCsrf();

        MvcResult registerResult = mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"concurrent_user\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").doesNotExist())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andReturn();

        Cookie initialRefreshCookie = registerResult.getResponse().getCookie("refresh_token");
        assertThat(initialRefreshCookie).isNotNull();

        // Only REFRESH token row is persisted (no ACCESS token rows).
        assertThat(tokenRepository.findAll())
                .hasSize(1)
                .allMatch(t -> t.getTokenCategory() == TokenCategory.REFRESH && t.getToken() == null);

        String initialHash = tokenHashService.sha256Hex(initialRefreshCookie.getValue());
        Token initialRefreshEntity = tokenRepository
                .findByTokenHashAndTokenCategory(initialHash, TokenCategory.REFRESH)
                .orElseThrow();
        String familyId = initialRefreshEntity.getFamilyId();
        assertThat(familyId).isNotBlank();

        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<MvcResult> future1 = executor.submit(() -> executeRefresh(initialRefreshCookie, csrf, ready, start));
            Future<MvcResult> future2 = executor.submit(() -> executeRefresh(initialRefreshCookie, csrf, ready, start));

            assertThat(ready.await(10, TimeUnit.SECONDS)).isTrue();
            start.countDown();

            MvcResult r1 = future1.get(15, TimeUnit.SECONDS);
            MvcResult r2 = future2.get(15, TimeUnit.SECONDS);

            List<MvcResult> results = List.of(r1, r2);
            List<MvcResult> succeeded = results.stream()
                    .filter(r -> r.getResponse().getStatus() == 200)
                    .toList();
            List<MvcResult> failed = results.stream()
                    .filter(r -> r.getResponse().getStatus() == 401)
                    .toList();

            assertThat(succeeded)
                    .as("Expected exactly one concurrent refresh request to succeed (statuses: %s, %s)",
                            r1.getResponse().getStatus(), r2.getResponse().getStatus())
                    .hasSize(1);
            assertThat(failed)
                    .as("Expected the competing concurrent refresh request to fail with 401 reuse detection")
                    .hasSize(1);

            MvcResult winner = succeeded.getFirst();
            Cookie rotatedRefreshCookie = winner.getResponse().getCookie("refresh_token");
            Cookie rotatedAccessCookie = winner.getResponse().getCookie("access_token");
            assertThat(rotatedRefreshCookie).isNotNull();
            assertThat(rotatedAccessCookie).isNotNull();

            // Only the 2 REFRESH rows exist in the family; both must be revoked/expired.
            List<Token> familyTokens = tokenRepository.findAll().stream()
                    .filter(t -> familyId.equals(t.getFamilyId()))
                    .toList();
            assertThat(familyTokens)
                    .hasSize(2)
                    .allSatisfy(t -> {
                        assertThat(t.getTokenCategory()).isEqualTo(TokenCategory.REFRESH);
                        assertThat(t.isExpired()).isTrue();
                        assertThat(t.isRevoked()).isTrue();
                        assertThat(t.getRevokedAt()).isNotNull();
                    });

            Token refreshedInitial = tokenRepository.findById(initialRefreshEntity.getId()).orElseThrow();
            String rotatedHash = tokenHashService.sha256Hex(rotatedRefreshCookie.getValue());
            Token rotatedEntity = tokenRepository
                    .findByTokenHashAndTokenCategory(rotatedHash, TokenCategory.REFRESH)
                    .orElseThrow();
            assertThat(refreshedInitial.getReplacedById()).isEqualTo(rotatedEntity.getId());

            // Rotated refresh token must now be rejected.
            mockMvc.perform(post("/auth/refresh-token")
                            .cookie(rotatedRefreshCookie, csrf.cookie())
                            .header(csrf.headerName(), csrf.token()))
                    .andExpect(status().isUnauthorized());
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void enforcesRbacAccessMatrixAndDeleteBlocksRefreshOnActualPostgreSql() throws Exception {
        BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
        User pgUser = userRepository.save(User.builder()
                .username("pg_user")
                .password(encoder.encode("StrongPass123!"))
                .role(Role.USER)
                .build());
        User pgAdmin = userRepository.save(User.builder()
                .username("pg_admin")
                .password(encoder.encode("StrongPass123!"))
                .role(Role.ADMIN)
                .build());

        CsrfPair csrf = fetchCsrf();
        AuthCookies userCookies = loginForCookies("pg_user", "StrongPass123!", csrf);
        AuthCookies adminCookies = loginForCookies("pg_admin", "StrongPass123!", csrf);

        mockMvc.perform(get("/admin/users")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin/users").cookie(userCookies.accessCookie()))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").cookie(userCookies.accessCookie()))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/dashboard/summary").cookie(userCookies.accessCookie()))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/auth/me").cookie(userCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("pg_user"));

        mockMvc.perform(get("/admin/users").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.content[0].password").doesNotExist());
        mockMvc.perform(get("/admin/dashboard/summary").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers").value(2))
                .andExpect(jsonPath("$.roleCounts.USER").value(1))
                .andExpect(jsonPath("$.roleCounts.ADMIN").value(1));

        // Admin cannot delete self on PostgreSQL
        mockMvc.perform(delete("/admin/users/" + pgAdmin.getId())
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isBadRequest());

        // Role update revokes target user's refresh token immediately
        mockMvc.perform(put("/admin/users/" + pgUser.getId() + "/role")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"CLIENT\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("CLIENT"));
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(userCookies.refreshCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        // Deleted user cannot refresh on PostgreSQL
        mockMvc.perform(delete("/admin/users/" + pgUser.getId())
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent());
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(userCookies.refreshCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());
    }

    private MvcResult executeRefresh(
            Cookie refreshCookie,
            CsrfPair csrf,
            CountDownLatch ready,
            CountDownLatch start) throws Exception {
        ready.countDown();
        start.await(10, TimeUnit.SECONDS);
        return mockMvc.perform(post("/auth/refresh-token")
                        .cookie(refreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andReturn();
    }

    private AuthCookies loginForCookies(String username, String password, CsrfPair csrf) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();
        Cookie access = result.getResponse().getCookie("access_token");
        Cookie refresh = result.getResponse().getCookie("refresh_token");
        assertThat(access).isNotNull();
        assertThat(refresh).isNotNull();
        return new AuthCookies(access, refresh);
    }

    private CsrfPair fetchCsrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/csrf"))
                .andExpect(status().isNoContent())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        return new CsrfPair(cookie, "X-XSRF-TOKEN", cookie.getValue());
    }

    private record CsrfPair(Cookie cookie, String headerName, String token) {
    }

    private record AuthCookies(Cookie accessCookie, Cookie refreshCookie) {
    }
}
