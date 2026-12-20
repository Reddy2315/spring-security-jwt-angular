package com.security.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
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
    void csrfEndpointSetsCookieWithoutReturningTokenInBody() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/csrf"))
                .andExpect(status().isNoContent())
                .andExpect(content().string(""))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();

        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.isHttpOnly()).isFalse();
        assertThat(cookie.getAttribute("SameSite")).isEqualTo("Lax");
    }

    @Test
    void publicRegisterSetsHttpOnlyAccessAndRefreshCookiesAndOmitsTokensFromJson() throws Exception {
        CsrfPair csrf = fetchCsrf();

        MvcResult result = mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"alice\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("alice"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.expires_in").value(300))
                .andExpect(jsonPath("$.access_token").doesNotExist())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andExpect(jsonPath("$.token_type").doesNotExist())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(header().string("Pragma", "no-cache"))
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andReturn();

        List<String> setCookies = result.getResponse().getHeaders(HttpHeaders.SET_COOKIE);
        assertThat(setCookies)
                .anySatisfy(c -> assertThat(c)
                        .contains("access_token=")
                        .contains("HttpOnly")
                        .contains("Path=/api/v1")
                        .contains("Max-Age=300")
                        .contains("SameSite=Lax")
                        .doesNotContain("Domain="))
                .anySatisfy(c -> assertThat(c)
                        .contains("refresh_token=")
                        .contains("HttpOnly")
                        .contains("Path=/api/v1/auth")
                        .contains("Max-Age=604800")
                        .contains("SameSite=Lax")
                        .doesNotContain("Domain="));

        Cookie accessCookie = result.getResponse().getCookie("access_token");
        Cookie refreshCookie = result.getResponse().getCookie("refresh_token");
        assertThat(accessCookie).isNotNull();
        assertThat(refreshCookie).isNotNull();

        // Only SHA-256 hash of REFRESH token is persisted; ZERO ACCESS rows are created.
        List<Token> storedTokens = tokenRepository.findAll();
        assertThat(storedTokens)
                .hasSize(1)
                .allSatisfy(t -> {
                    assertThat(t.getTokenCategory()).isEqualTo(TokenCategory.REFRESH);
                    assertThat(t.getToken()).isNull();
                    assertThat(t.getTokenHash()).isEqualTo(tokenHashService.sha256Hex(refreshCookie.getValue()));
                });

        // Access cookie authenticates protected endpoint; Authorization: Bearer header is IGNORED.
        mockMvc.perform(get("/auth/me").cookie(accessCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("alice"));

        mockMvc.perform(get("/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessCookie.getValue()))
                .andExpect(status().isUnauthorized());

        // Sending refresh_token cookie as access_token must be rejected.
        mockMvc.perform(get("/auth/me")
                        .cookie(new Cookie("access_token", refreshCookie.getValue())))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void publicRegisterRejectsAdminAndClientRoles() throws Exception {
        CsrfPair csrf = fetchCsrf();

        mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"eviladmin\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"evilclient\",\"password\":\"StrongPass123!\",\"role\":\"CLIENT\"}"))
                .andExpect(status().isForbidden());

        assertThat(userRepository.existsUserByUsername("eviladmin")).isFalse();
        assertThat(userRepository.existsUserByUsername("evilclient")).isFalse();
    }

    @Test
    void publicRegisterRejectsDuplicateUsernameAndWeakInput() throws Exception {
        CsrfPair csrf = fetchCsrf();

        mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"bob\",\"password\":\"AnotherPass123!\"}"))
                .andExpect(status().isConflict());

        mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"ab\",\"password\":\"short\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errors").isArray());
    }

    @Test
    void loginSuccessFailureAndRequiresCsrf() throws Exception {
        seedUser("charlie", "StrongPass123!", Role.USER);
        CsrfPair csrf = fetchCsrf();

        // Missing or invalid CSRF on login and register must be rejected with 403.
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), "invalid-csrf")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nocsrf\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isForbidden());

        mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"WrongPassword!\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));

        mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nobody\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid credentials"));

        MvcResult ok = mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"charlie\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("charlie"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.expires_in").value(300))
                .andExpect(jsonPath("$.access_token").doesNotExist())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();

        Cookie accessCookie = ok.getResponse().getCookie("access_token");
        assertThat(accessCookie).isNotNull();

        mockMvc.perform(get("/auth/me").cookie(accessCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("charlie"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.password").doesNotExist());
    }

    @Test
    void rejectsExpiredInvalidIssuerInvalidAudienceWrongTypeAndTamperedAccessCookie() throws Exception {
        User user = seedUser("dana", "StrongPass123!", Role.USER);
        Instant now = Instant.now();

        String expiredJwt = signCustomJwt(user.getUsername(), jwtProperties.getIssuer(), jwtProperties.getAudience(),
                now.minus(10, ChronoUnit.MINUTES), now.minus(5, ChronoUnit.MINUTES), "ACCESS");
        String wrongIssuerJwt = signCustomJwt(user.getUsername(), "wrong-issuer", jwtProperties.getAudience(),
                now, now.plus(5, ChronoUnit.MINUTES), "ACCESS");
        String wrongAudienceJwt = signCustomJwt(user.getUsername(), jwtProperties.getIssuer(), "wrong-audience",
                now, now.plus(5, ChronoUnit.MINUTES), "ACCESS");
        String refreshClaimJwt = signCustomJwt(user.getUsername(), jwtProperties.getIssuer(), jwtProperties.getAudience(),
                now, now.plus(5, ChronoUnit.MINUTES), "REFRESH");

        mockMvc.perform(get("/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").cookie(new Cookie("access_token", expiredJwt))).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").cookie(new Cookie("access_token", wrongIssuerJwt))).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").cookie(new Cookie("access_token", wrongAudienceJwt))).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").cookie(new Cookie("access_token", refreshClaimJwt))).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/auth/me").cookie(new Cookie("access_token", "not.a.valid.jwt"))).andExpect(status().isUnauthorized());
    }

    @Test
    void refreshTokenRequiresCsrfRotatesBothCookiesAndDetectsReuse() throws Exception {
        CsrfPair csrf = fetchCsrf();
        MvcResult registerResult = mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"eve\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie initialRefreshCookie = registerResult.getResponse().getCookie("refresh_token");
        assertThat(initialRefreshCookie).isNotNull();

        mockMvc.perform(post("/auth/refresh-token").cookie(initialRefreshCookie))
                .andExpect(status().isForbidden());

        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh-token")
                        .cookie(initialRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("eve"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andExpect(jsonPath("$.expires_in").value(300))
                .andExpect(jsonPath("$.access_token").doesNotExist())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();

        Cookie rotatedRefreshCookie = refreshResult.getResponse().getCookie("refresh_token");
        Cookie rotatedAccessCookie = refreshResult.getResponse().getCookie("access_token");
        assertThat(rotatedRefreshCookie).isNotNull();
        assertThat(rotatedAccessCookie).isNotNull();
        assertThat(rotatedRefreshCookie.getValue()).isNotEqualTo(initialRefreshCookie.getValue());

        mockMvc.perform(get("/auth/me").cookie(rotatedAccessCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("eve"));

        // Reusing old refresh token revokes the entire refresh family and clears both cookies.
        MvcResult reuseResult = mockMvc.perform(post("/auth/refresh-token")
                        .cookie(initialRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized())
                .andReturn();
        assertThat(reuseResult.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .anySatisfy(c -> assertThat(c).contains("access_token=").contains("Max-Age=0"))
                .anySatisfy(c -> assertThat(c).contains("refresh_token=").contains("Max-Age=0"));

        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(rotatedRefreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRevokesRefreshFamilyClearsBothCookiesAndDocumentsStatelessTradeOff() throws Exception {
        CsrfPair csrf = fetchCsrf();
        MvcResult registerResult = mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"frank\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();

        Cookie accessCookie = registerResult.getResponse().getCookie("access_token");
        Cookie refreshCookie = registerResult.getResponse().getCookie("refresh_token");

        mockMvc.perform(post("/auth/logout").cookie(accessCookie, refreshCookie, csrf.cookie()))
                .andExpect(status().isForbidden());

        MvcResult logoutResult = mockMvc.perform(post("/auth/logout")
                        .cookie(accessCookie, refreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent())
                .andExpect(header().string("Cache-Control", "no-store"))
                .andReturn();

        assertThat(logoutResult.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .anySatisfy(c -> assertThat(c).contains("access_token=").contains("Path=/api/v1").contains("Max-Age=0"))
                .anySatisfy(c -> assertThat(c).contains("refresh_token=").contains("Path=/api/v1/auth").contains("Max-Age=0"));

        // Refresh family is revoked immediately.
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(refreshCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        // Documented stateless trade-off: a previously copied access JWT stays valid until its 5-min exp.
        mockMvc.perform(get("/auth/me").cookie(accessCookie))
                .andExpect(status().isOk());
    }

    @Test
    void enforcesRoleBasedAccessControlCsrfOnMutationsAndRevokesRefreshOnRoleChangeOrDelete() throws Exception {
        User regularUser = seedUser("user1", "StrongPass123!", Role.USER);
        seedUser("client1", "StrongPass123!", Role.CLIENT);
        User adminUser = seedUser("admin1", "StrongPass123!", Role.ADMIN);

        CsrfPair csrf = fetchCsrf();
        AuthCookies userCookies = loginForCookies("user1", "StrongPass123!", csrf);
        AuthCookies clientCookies = loginForCookies("client1", "StrongPass123!", csrf);
        AuthCookies adminCookies = loginForCookies("admin1", "StrongPass123!", csrf);

        // Anonymous requests
        mockMvc.perform(get("/auth/me")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/users")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin/dashboard/summary")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin/users")).andExpect(status().isUnauthorized());
        mockMvc.perform(get("/admin/users/" + regularUser.getId())).andExpect(status().isUnauthorized());
        mockMvc.perform(post("/admin/users")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"anon\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/client")).andExpect(status().isUnauthorized());

        // Authenticated mutations WITHOUT CSRF must be rejected with 403.
        mockMvc.perform(post("/admin/users")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"nocsrf_admin\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/admin/users/" + regularUser.getId() + "/role")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"CLIENT\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(delete("/admin/users/" + regularUser.getId())
                        .cookie(adminCookies.accessCookie(), csrf.cookie()))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/client")
                        .cookie(clientCookies.accessCookie(), csrf.cookie()))
                .andExpect(status().isForbidden());

        // USER access matrix
        mockMvc.perform(get("/auth/me").cookie(userCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.username").value("user1"))
                .andExpect(jsonPath("$.password").doesNotExist());
        mockMvc.perform(get("/users").cookie(userCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin").cookie(userCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/dashboard/summary").cookie(userCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/users").cookie(userCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/users/" + adminUser.getId()).cookie(userCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/client").cookie(userCookies.accessCookie())).andExpect(status().isForbidden());

        // CLIENT access matrix
        mockMvc.perform(get("/users").cookie(clientCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/users").cookie(clientCookies.accessCookie())).andExpect(status().isForbidden());
        mockMvc.perform(get("/client").cookie(clientCookies.accessCookie())).andExpect(status().isOk());
        mockMvc.perform(post("/client").cookie(clientCookies.accessCookie(), csrf.cookie()).header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk());
        mockMvc.perform(put("/client").cookie(clientCookies.accessCookie(), csrf.cookie()).header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk());
        mockMvc.perform(delete("/client").cookie(clientCookies.accessCookie(), csrf.cookie()).header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk());

        // ADMIN directory includes ALL roles without password hashes
        mockMvc.perform(get("/users").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3))
                .andExpect(jsonPath("$[0].password").doesNotExist());
        mockMvc.perform(get("/admin/dashboard/summary").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers").value(3))
                .andExpect(jsonPath("$.roleCounts.USER").value(1))
                .andExpect(jsonPath("$.roleCounts.CLIENT").value(1))
                .andExpect(jsonPath("$.roleCounts.ADMIN").value(1));
        mockMvc.perform(get("/admin/users").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(3))
                .andExpect(jsonPath("$.content[0].password").doesNotExist());
        mockMvc.perform(get("/admin/users").param("role", "ADMIN").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1))
                .andExpect(jsonPath("$.content[0].username").value("admin1"));
        mockMvc.perform(get("/admin/users").param("search", "user").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalElements").value(1));
        mockMvc.perform(get("/admin/users").param("page", "0").param("size", "2").cookie(adminCookies.accessCookie()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.content.length()").value(2))
                .andExpect(jsonPath("$.totalPages").value(2));

        // Admin user creation with CSRF
        MvcResult created = mockMvc.perform(post("/admin/users")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"newadmin\",\"password\":\"StrongPass123!\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.username").value("newadmin"))
                .andExpect(jsonPath("$.role").value("ADMIN"))
                .andReturn();
        int createdId = jsonMapper.readTree(created.getResponse().getContentAsString()).get("id").asInt();
        AuthCookies newAdminCookies = loginForCookies("newadmin", "StrongPass123!", csrf);

        // Admin cannot demote or delete self
        mockMvc.perform(put("/admin/users/" + adminUser.getId() + "/role")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"USER\"}"))
                .andExpect(status().isBadRequest());
        mockMvc.perform(delete("/admin/users/" + adminUser.getId())
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isBadRequest());

        // Demoting newadmin revokes its refresh family so it cannot refresh ADMIN authorities
        mockMvc.perform(put("/admin/users/" + createdId + "/role")
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"role\":\"USER\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("USER"));
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(newAdminCookies.refreshCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        // Re-login after demotion gives USER role and blocks /admin/users
        AuthCookies demotedCookies = loginForCookies("newadmin", "StrongPass123!", csrf);
        mockMvc.perform(get("/admin/users").cookie(demotedCookies.accessCookie()))
                .andExpect(status().isForbidden());

        // Deleting user blocks refresh
        mockMvc.perform(delete("/admin/users/" + createdId)
                        .cookie(adminCookies.accessCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent());
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(demotedCookies.refreshCookie(), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());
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

    @Test
    void enforcesFineGrainedMethodPermissionsAndUrlRoleBoundaries() throws Exception {
        CsrfPair csrf = fetchCsrf();

        // ROLE_ADMIN without admin:read -> denied on admin read endpoints even though URL role passes
        String adminWithoutRead = signCustomJwtWithAuthorities("admin_noread", List.of("ROLE_ADMIN", "admin:create"));
        mockMvc.perform(get("/admin").cookie(new Cookie("access_token", adminWithoutRead)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/users").cookie(new Cookie("access_token", adminWithoutRead)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/dashboard/summary").cookie(new Cookie("access_token", adminWithoutRead)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").cookie(new Cookie("access_token", adminWithoutRead)))
                .andExpect(status().isForbidden());

        // ROLE_ADMIN without admin:create -> denied on admin create endpoints
        String adminWithoutCreate = signCustomJwtWithAuthorities("admin_nocreate", List.of("ROLE_ADMIN", "admin:read"));
        mockMvc.perform(post("/admin/users")
                        .cookie(new Cookie("access_token", adminWithoutCreate), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"blocked\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/admin")
                        .cookie(new Cookie("access_token", adminWithoutCreate), csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isForbidden());

        // ROLE_CLIENT without client:read -> denied on GET /client even though URL role passes
        String clientWithoutRead = signCustomJwtWithAuthorities("client_noread", List.of("ROLE_CLIENT", "client:create"));
        mockMvc.perform(get("/client").cookie(new Cookie("access_token", clientWithoutRead)))
                .andExpect(status().isForbidden());

        // ROLE_USER WITH admin:read authority (no ROLE_ADMIN) -> still blocked by URL-level hasRole("ADMIN")
        String userWithForgedAdminPerm = signCustomJwtWithAuthorities("user_perm", List.of("ROLE_USER", "admin:read", "admin:create"));
        mockMvc.perform(get("/admin/users").cookie(new Cookie("access_token", userWithForgedAdminPerm)))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/users").cookie(new Cookie("access_token", userWithForgedAdminPerm)))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/admin/users")
                        .cookie(new Cookie("access_token", userWithForgedAdminPerm), csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"forged\",\"password\":\"StrongPass123!\",\"role\":\"USER\"}"))
                .andExpect(status().isForbidden());

        // Newly registered USER cannot access /admin/**, /users/**, or /client/**
        MvcResult reg = mockMvc.perform(post("/auth/register")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"fresh_user\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andReturn();
        Cookie freshUserCookie = reg.getResponse().getCookie("access_token");
        mockMvc.perform(get("/admin").cookie(freshUserCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/users").cookie(freshUserCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/users").cookie(freshUserCookie)).andExpect(status().isForbidden());
        mockMvc.perform(get("/client").cookie(freshUserCookie)).andExpect(status().isForbidden());
    }

    @Test
    void expiredOrMalformedAccessCookieDoesNotBlockPublicAuthEndpoints() throws Exception {
        User user = seedUser("edgeuser", "StrongPass123!", Role.USER);
        Instant now = Instant.now();
        String expiredJwt = signCustomJwt(
                user.getUsername(),
                jwtProperties.getIssuer(),
                jwtProperties.getAudience(),
                now.minus(10, ChronoUnit.MINUTES),
                now.minus(5, ChronoUnit.MINUTES),
                "ACCESS");
        Cookie expiredAccessCookie = new Cookie("access_token", expiredJwt);
        Cookie malformedAccessCookie = new Cookie("access_token", "not.a.valid.jwt");

        CsrfPair csrf = fetchCsrf();

        // Expired access cookie + valid login succeeds and rotates both cookies.
        MvcResult loginWithExpired = mockMvc.perform(post("/auth/login")
                        .cookie(expiredAccessCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"edgeuser\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("edgeuser"))
                .andExpect(jsonPath("$.access_token").doesNotExist())
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andReturn();
        Cookie validRefresh1 = loginWithExpired.getResponse().getCookie("refresh_token");
        assertThat(validRefresh1).isNotNull();

        // Malformed access cookie + valid login succeeds.
        MvcResult loginWithMalformed = mockMvc.perform(post("/auth/login")
                        .cookie(malformedAccessCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"edgeuser\",\"password\":\"StrongPass123!\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("edgeuser"))
                .andReturn();
        Cookie validRefresh2 = loginWithMalformed.getResponse().getCookie("refresh_token");
        assertThat(validRefresh2).isNotNull();

        // Expired access cookie + valid refresh cookie succeeds and rotates cookies.
        MvcResult refreshWithExpired = mockMvc.perform(post("/auth/refresh-token")
                        .cookie(expiredAccessCookie, validRefresh2, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("edgeuser"))
                .andReturn();
        Cookie rotatedRefresh1 = refreshWithExpired.getResponse().getCookie("refresh_token");
        assertThat(rotatedRefresh1).isNotNull();

        // Malformed access cookie + valid refresh cookie succeeds and rotates cookies.
        MvcResult refreshWithMalformed = mockMvc.perform(post("/auth/refresh-token")
                        .cookie(malformedAccessCookie, rotatedRefresh1, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("edgeuser"))
                .andReturn();
        Cookie rotatedRefresh2 = refreshWithMalformed.getResponse().getCookie("refresh_token");
        assertThat(rotatedRefresh2).isNotNull();

        // Expired/malformed access cookie + GET /auth/csrf succeeds.
        mockMvc.perform(get("/auth/csrf").cookie(expiredAccessCookie))
                .andExpect(status().isNoContent());
        mockMvc.perform(get("/auth/csrf").cookie(malformedAccessCookie))
                .andExpect(status().isNoContent());

        // Expired access cookie + logout succeeds, revokes refresh family, and clears both cookies.
        MvcResult logoutWithExpired = mockMvc.perform(post("/auth/logout")
                        .cookie(expiredAccessCookie, rotatedRefresh2, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent())
                .andReturn();
        assertThat(logoutWithExpired.getResponse().getHeaders(HttpHeaders.SET_COOKIE))
                .anySatisfy(c -> assertThat(c).contains("access_token=").contains("Max-Age=0"))
                .anySatisfy(c -> assertThat(c).contains("refresh_token=").contains("Max-Age=0"));

        // Revoked refresh cookie can no longer be used after logout.
        mockMvc.perform(post("/auth/refresh-token")
                        .cookie(expiredAccessCookie, rotatedRefresh2, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isUnauthorized());

        // Sanity: malformed access cookie + logout also returns 204 cleanly.
        mockMvc.perform(post("/auth/logout")
                        .cookie(malformedAccessCookie, csrf.cookie())
                        .header(csrf.headerName(), csrf.token()))
                .andExpect(status().isNoContent());

        // Sanity: valid access cookie from login is ignored when sent only in Authorization: Bearer header.
        Cookie freshAccess = loginWithMalformed.getResponse().getCookie("access_token");
        assertThat(freshAccess).isNotNull();
        mockMvc.perform(get("/auth/me")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + freshAccess.getValue()))
                .andExpect(status().isUnauthorized());
    }

    private String signCustomJwtWithAuthorities(String subject, List<String> authorities) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(jwtProperties.getIssuer())
                .audience(List.of(jwtProperties.getAudience()))
                .subject(subject)
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .notBefore(now)
                .expiresAt(now.plus(5, ChronoUnit.MINUTES))
                .claim("token_type", "ACCESS")
                .claim("authorities", authorities)
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();
        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private User seedUser(String username, String rawPassword, Role role) {
        return userRepository.save(User.builder()
                .username(username)
                .password(passwordEncoder.encode(rawPassword))
                .role(role)
                .build());
    }

    private AuthCookies loginForCookies(String username, String password, CsrfPair csrf) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .cookie(csrf.cookie())
                        .header(csrf.headerName(), csrf.token())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return new AuthCookies(
                result.getResponse().getCookie("access_token"),
                result.getResponse().getCookie("refresh_token"));
    }

    private CsrfPair fetchCsrf() throws Exception {
        MvcResult result = mockMvc.perform(get("/auth/csrf"))
                .andExpect(status().isNoContent())
                .andReturn();
        Cookie cookie = result.getResponse().getCookie("XSRF-TOKEN");
        assertThat(cookie).isNotNull();
        return new CsrfPair(cookie, "X-XSRF-TOKEN", cookie.getValue());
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

    private record AuthCookies(Cookie accessCookie, Cookie refreshCookie) {
    }
}
