package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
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
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.security.jwt.models.token.Token;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.repository.TokenRepository;
import com.security.jwt.repository.UserRepository;
import com.security.jwt.services.TokenHashService;

import jakarta.servlet.http.Cookie;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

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
    private JsonMapper jsonMapper;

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
        MvcResult registerResult = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"concurrent_user\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie initialRefreshCookie = registerResult.getResponse().getCookie("refresh_token");
        assertThat(initialRefreshCookie).isNotNull();

        String initialHash = tokenHashService.sha256Hex(initialRefreshCookie.getValue());
        Token initialRefreshEntity = tokenRepository
                .findByTokenHashAndTokenCategory(initialHash, TokenCategory.REFRESH)
                .orElseThrow();
        String familyId = initialRefreshEntity.getFamilyId();
        assertThat(familyId).isNotBlank();

        CsrfPair csrf = fetchCsrf();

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
            String rotatedAccessToken = extractField(winner, "access_token");
            assertThat(rotatedRefreshCookie).isNotNull();

            // Verify token-family revocation persisted cleanly after the losing thread raised InvalidTokenException.
            List<Token> familyTokens = tokenRepository.findAll().stream()
                    .filter(t -> familyId.equals(t.getFamilyId()))
                    .toList();
            assertThat(familyTokens)
                    .hasSize(4)
                    .allSatisfy(t -> {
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

            // Both the rotated refresh token and rotated access token must now be rejected.
            mockMvc.perform(post("/auth/refresh-token")
                            .cookie(rotatedRefreshCookie, csrf.cookie())
                            .header(csrf.headerName(), csrf.token()))
                    .andExpect(status().isUnauthorized());

            mockMvc.perform(get("/users")
                            .header(HttpHeaders.AUTHORIZATION, "Bearer " + rotatedAccessToken))
                    .andExpect(status().isUnauthorized());
        } finally {
            executor.shutdownNow();
        }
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

    private CsrfPair fetchCsrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        JsonNode node = jsonMapper.readTree(result.getResponse().getContentAsString());
        return new CsrfPair(cookie, node.get("headerName").asString(), cookie.getValue());
    }

    private String extractField(MvcResult result, String field) throws Exception {
        JsonNode node = jsonMapper.readTree(result.getResponse().getContentAsString());
        return node.get(field).asString();
    }

    private record CsrfPair(Cookie cookie, String headerName, String token) {
    }
}
