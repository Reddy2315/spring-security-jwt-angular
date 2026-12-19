package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import com.security.jwt.config.JwtProperties;
import com.security.jwt.models.auth.Role;
import com.security.jwt.models.auth.User;
import com.security.jwt.models.token.Token;
import com.security.jwt.models.token.TokenCategory;
import com.security.jwt.models.token.TokenType;
import com.security.jwt.repository.TokenRepository;
import com.security.jwt.repository.UserRepository;
import com.security.jwt.services.TokenCleanupService;
import com.security.jwt.services.TokenHashService;

import jakarta.servlet.http.Cookie;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JsonMapper jsonMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private TokenRepository tokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtEncoder jwtEncoder;

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private TokenHashService tokenHashService;

    @Autowired
    private TokenCleanupService tokenCleanupService;

    @BeforeEach
    void cleanDatabase() {
        tokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void publicRegisterAssignsUserRoleAndSetsHttpOnlyRefreshCookie() throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andReturn();

        List<String> setCookies = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(setCookies)
                .anySatisfy(c -> assertThat(c)
                        .contains("refresh_token=")
                        .contains("HttpOnly")
                        .contains("Path=/api/v1/auth"));

        Cookie refreshCookie = result.getResponse().getCookie("refresh_token");
        assertThat(refreshCookie).isNotNull();

        // Confirm raw refresh token is NEVER stored in the database (only SHA-256 hash)
        List<Token> storedTokens = tokenRepository.findAll();
        assertThat(storedTokens)
                .hasSize(2)
                .allSatisfy(t -> assertThat(t.getToken()).isNull());
        assertThat(storedTokens)
                .anyMatch(t -> t.getTokenCategory() == TokenCategory.REFRESH
                        && tokenHashService.sha256Hex(refreshCookie.getValue()).equals(t.getTokenHash()));
    }

    @Test
    void publicRegisterRejectsAdminAndClientRoles() throws Exception {
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"eviladmin\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"evilclient\",\"password\":\"StrongPass123!\",\"role\":\"CLIENT\"}"))
                .andExpect(status().isForbidden());

        assertThat(userRepository.existsUserByUsername("eviladmin")).isFalse();
        assertThat(userRepository.existsUserByUsername("evilclient")).isFalse();
    }

    @Test
    void publicRegisterRejectsDuplicateUsernameAndWeakInput() throws Exception {
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"AnotherPass123!\"}"))
                .andExpect(status().isConflict());

        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ab\",\"password\":\"short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors").isArray());
    }

    @Test
    void loginSuccessAndFailure() throws Exception {
        seedUser("charlie", "StrongPass123!", Role.USER);

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"WrongPassword!\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));

        MvcResult ok = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.name").value("charlie"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andReturn();

        String accessToken = extractField(ok, "access_token");
        mockMvc.perform(get("/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("charlie"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void rejectsExpiredInvalidIssuerInvalidAudienceAndTamperedJwt() throws Exception {
        User user = seedUser("dana", "StrongPass123!", Role.USER);
        Instant now = Instant.now();

        String expiredJwt = signCustomJwt(
                user.getUsername(),
                jwtProperties.getIssuer(),
                jwtProperties.getAudience(),
                now.minus(10, ChronoUnit.MINUTES),
                now.minus(5, ChronoUnit.MINUTES),
                "ACCESS");

        String wrongIssuerJwt = signCustomJwt(
                user.getUsername(),
                "wrong-issuer",
                jwtProperties.getAudience(),
                now,
                now.plus(5, ChronoUnit.MINUTES),
                "ACCESS");

        String wrongAudienceJwt = signCustomJwt(
                user.getUsername(),
                jwtProperties.getIssuer(),
                "wrong-audience",
                now,
                now.plus(5, ChronoUnit.MINUTES),
                "ACCESS");

        String refreshClaimJwt = signCustomJwt(
                user.getUsername(),
                jwtProperties.getIssuer(),
                jwtProperties.getAudience(),
                now,
                now.plus(5, ChronoUnit.MINUTES),
                "REFRESH");

        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + expiredJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongIssuerJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongAudienceJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + refreshClaimJwt))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer not.a.valid.jwt"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void refreshTokenRequiresCsrfRotatesAtomicallyAndDetectsReuse() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"eve\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie initialRefreshCookie = loginResult.getResponse().getCookie("refresh_token");
        assertThat(initialRefreshCookie).isNotNull();

        // Missing CSRF token must be rejected
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(initialRefreshCookie))
                .andExpect(status().isForbidden());

        CsrfPair csrf = fetchCsrf();

        // Refresh succeeds and issues rotated refresh cookie + new access token
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh-token")
                        .cookie(initialRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andReturn();

        Cookie rotatedRefreshCookie = refreshResult.getResponse().getCookie("refresh_token");
        String rotatedAccessToken = extractField(refreshResult, "access_token");
        assertThat(rotatedRefreshCookie).isNotNull();
        assertThat(rotatedRefreshCookie.getValue()).isNotEqualTo(initialRefreshCookie.getValue());

        // New access token works
        mockMvc.perform(get("/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + rotatedAccessToken))
                .andExpect(status().isOk());

        // Reusing the OLD refresh token triggers reuse detection and revokes the entire family
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(initialRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        // Rotated refresh token and access token in the same family are now revoked
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(rotatedRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(get("/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + rotatedAccessToken))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRevokesTokensAndClearsRefreshCookie() throws Exception {
        MvcResult registerResult = mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"frank\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        String accessToken = extractField(registerResult, "access_token");
        Cookie refreshCookie = registerResult.getResponse().getCookie("refresh_token");
        CsrfPair csrf = fetchCsrf();

        mockMvc.perform(post("/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                        .cookie(refreshCookie, csrf.cookie()))
                .andExpect(status().isForbidden());

        MvcResult logoutResult = mockMvc.perform(post("/auth/logout")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                        .cookie(refreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent())
                .andReturn();

        assertThat(logoutResult.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .anySatisfy(c -> assertThat(c).contains("refresh_token=").contains("Max-Age=0"));

        mockMvc.perform(get("/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(refreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void enforcesRoleBasedAccessControlForUserClientAndAdmin() throws Exception {
        seedUser("user1", "StrongPass123!", Role.USER);
        seedUser("client1", "StrongPass123!", Role.CLIENT);
        seedUser("admin1", "StrongPass123!", Role.ADMIN);

        String userToken = loginAndGetAccessToken("user1", "StrongPass123!");
        String clientToken = loginAndGetAccessToken("client1", "StrongPass123!");
        String adminToken = loginAndGetAccessToken("admin1", "StrongPass123!");

        // Unauthenticated requests
        mockMvc.perform(get("/users")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/client")).andExpect(status().isUnauthorized());

        // /users accessible to all authenticated roles without exposing password hashes
        mockMvc.perform(get("/users").header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].password").doesNotExist());

        // /admin allowed only for ADMIN
        mockMvc.perform(get("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)).andExpect(status().isOk());
        mockMvc.perform(post("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)).andExpect(status().isOk());
        mockMvc.perform(put("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)).andExpect(status().isOk());
        mockMvc.perform(delete("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)).andExpect(status().isOk());

        mockMvc.perform(get("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken)).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin").header(HttpHeaders.AUTHORIZATION, "Bearer " + clientToken)).andExpect(status().isForbidden());

        // Protected admin provisioning endpoint
        mockMvc.perform(post("/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"newadmin\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"newadmin\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("newadmin"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andExpect(jsonPath("$.password").doesNotExist());

        // /client allowed only for CLIENT (preserves class-level @PreAuthorize("hasRole('CLIENT')"))
        mockMvc.perform(get("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + clientToken)).andExpect(status().isOk());
        mockMvc.perform(post("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + clientToken)).andExpect(status().isOk());
        mockMvc.perform(put("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + clientToken)).andExpect(status().isOk());
        mockMvc.perform(delete("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + clientToken)).andExpect(status().isOk());

        // Method-level @PreAuthorize("hasAuthority('client:read')") overrides class-level hasRole('CLIENT'),
        // and ADMIN grants client:* authorities (matching existing repo behavior and AccessComponent UI).
        mockMvc.perform(get("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken)).andExpect(status().isForbidden());
        mockMvc.perform(get("/client").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)).andExpect(status().isOk());
    }

    @Test
    void cleanupServiceDeletesOnlyOldExpiredOrRevokedTokens() {
        User user = seedUser("cleanupuser", "StrongPass123!", Role.USER);
        Instant old = Instant.now().minus(30, ChronoUnit.DAYS);
        Instant future = Instant.now().plus(1, ChronoUnit.DAYS);

        tokenRepository.save(Token.builder()
                .user(user)
                .tokenCategory(TokenCategory.REFRESH)
                .tokenType(TokenType.BEARER)
                .tokenHash(tokenHashService.sha256Hex("old-expired"))
                .issuedAt(old.minus(1, ChronoUnit.DAYS))
                .expiresAt(old)
                .expired(true)
                .revoked(true)
                .revokedAt(old)
                .build());

        tokenRepository.save(Token.builder()
                .user(user)
                .tokenCategory(TokenCategory.REFRESH)
                .tokenType(TokenType.BEARER)
                .tokenHash(tokenHashService.sha256Hex("active"))
                .issuedAt(Instant.now())
                .expiresAt(future)
                .expired(false)
                .revoked(false)
                .build());

        int deleted = tokenCleanupService.purgeExpiredTokens();
        assertThat(deleted).isEqualTo(1);
        assertThat(tokenRepository.count()).isEqualTo(1);
    }

    private User seedUser(String username, String rawPassword, Role role) {
        return userRepository.save(User.builder()
                .username(username)
                .password(passwordEncoder.encode(rawPassword))
                .role(role)
                .build());
    }

    private String loginAndGetAccessToken(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return extractField(result, "access_token");
    }

    private CsrfPair fetchCsrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/csrf"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
        assertThat(cookie).isNotNull();
        JsonNode node = jsonMapper.readTree(result.getResponse().getContentAsString());
        // SPAs (including Angular HttpClient) read the XSRF-TOKEN cookie value and send it in the header.
        return new CsrfPair(cookie, node.get("headerName").asString(), cookie.getValue());
    }

    private String extractField(MvcResult result, String field) throws Exception {
        JsonNode node = jsonMapper.readTree(result.getResponse().getContentAsString());
        return node.get(field).asString();
    }

    private String signCustomJwt(
            String subject,
            String issuer,
            String audience,
            Instant issuedAt,
            Instant expiresAt,
            String tokenTypeClaim) {
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .audience(List.of(audience))
                .subject(subject)
                .id(UUID.randomUUID().toString())
                .issuedAt(issuedAt)
                .notBefore(issuedAt)
                .expiresAt(expiresAt)
                .claim("token_type", tokenTypeClaim)
                .claim("authorities", List.of("ROLE_USER"))
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private record CsrfPair(Cookie cookie, String headerName, String token) {
    }
}
