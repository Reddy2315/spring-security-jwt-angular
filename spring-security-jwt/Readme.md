# Spring Security JWT Backend Guide

Spring Boot **4.2.1** (Java **25 LTS**) REST API implementing stateless `HttpOnly`-cookie JWT access authentication, opaque rotating refresh tokens with reuse detection, CSRF protection, and role/permission-based authorization backed by PostgreSQL.

For the full-stack overview, see the [root README](../README.md). For the frontend guide, see [angular/README.md](../angular/README.md). For sequence diagrams and security boundary analysis, see [SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md](../SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md).

---

## 1. Backend Architecture

- **Context path:** `/api/v1` (default port `8080`)
- **Session policy:** `SessionCreationPolicy.STATELESS` (no HTTP session, no Spring Session)
- **Access authentication:** Spring Security OAuth2 Resource Server + Nimbus JOSE + JWT (`HS256`), extracted strictly from the `access_token` `HttpOnly` cookie and validated locally without a database lookup
- **Refresh lifecycle:** Cryptographically random opaque tokens stored strictly as SHA-256 hex digests in PostgreSQL, delivered via the `refresh_token` `HttpOnly` cookie, rotated atomically with `PESSIMISTIC_WRITE` row locking and family-wide reuse detection
- **CSRF protection:** Double-submit cookie-to-header pattern (`XSRF-TOKEN` cookie + `X-XSRF-TOKEN` header) enforced on every unsafe HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`)
- **Schema management:** Hibernate/JPA (`ddl-auto: update` in `dev`/`test`, `ddl-auto: validate` in `prod`; no Flyway)

---

## 2. Spring Security Filter-Chain Overview

Configured in `SecurityConfiguration.java`:

1. **CORS** (`corsConfigurationSource`): Reads comma-separated `CORS_ALLOWED_ORIGINS` (exact origins, no trailing slashes), sets `allowCredentials(true)`, allows `Content-Type`, `Accept`, and `X-XSRF-TOKEN`, and allows `GET`, `POST`, `PUT`, `DELETE`, `OPTIONS`.
2. **CSRF** (`CookieCsrfTokenRepository.withHttpOnlyFalse()` + `SpaCsrfTokenRequestHandler`):
   - `XSRF-TOKEN` cookie is emitted at `Path=/` with `Secure` and `SameSite` matching `JwtProperties.CookieConfig`.
   - `SpaCsrfTokenRequestHandler` uses `CsrfTokenRequestAttributeHandler` (plain) when `X-XSRF-TOKEN` is supplied via header and `XorCsrfTokenRequestAttributeHandler` (BREACH-protected) otherwise.
   - An `ObjectPostProcessor<CsrfFilter>` resets `requireCsrfProtectionMatcher` to `CsrfFilter.DEFAULT_CSRF_MATCHER`. This is **critical**: Spring Security's `OAuth2ResourceServerConfigurer` otherwise registers a `BearerTokenRequestMatcher` exemption that would bypass CSRF for cookie-resolved JWT requests.
3. **Security headers:** `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`.
4. **Authorization rules:**
   - `OPTIONS /**` → `permitAll()`
   - `/auth/register`, `/auth/login`, `/auth/refresh-token`, `/auth/logout`, `/auth/csrf` → `permitAll()` (CSRF still enforced on unsafe methods)
   - `/admin/**` → `hasRole("ADMIN")`
   - `/users/**` → `hasRole("ADMIN")`
   - `/client/**` → `hasAnyRole("CLIENT", "ADMIN")`
   - Any other request → `authenticated()`
   - `@EnableMethodSecurity` adds fine-grained `@PreAuthorize("hasAuthority('...')")` checks on controllers.
5. **OAuth2 Resource Server JWT:**
   - Uses custom `bearerTokenResolver(this::resolveAccessTokenFromCookie)`.
   - Returns JSON `401 Unauthorized` on authentication failure via custom `authenticationEntryPoint`.
   - Returns JSON `403 Forbidden` on access denied via custom `accessDeniedHandler`.
6. **Logout:**
   - Mapped to `/auth/logout` (effective URL `/api/v1/auth/logout` because of `server.servlet.context-path: /api/v1`).
   - Invokes `LogoutService`, clears `SecurityContextHolder`, sets `Cache-Control: no-store` and `Pragma: no-cache`, and returns `204 No Content`.

---

## 3. Authentication & Authorization

### Public auth endpoint cookie isolation

`SecurityConfiguration.resolveAccessTokenFromCookie()` intentionally returns `null` for:

- `/auth/login`
- `/auth/register`
- `/auth/refresh-token`
- `/auth/logout`
- `/auth/csrf`

This guarantees that a stale, expired, or malformed `access_token` cookie automatically attached by the browser never blocks login, registration, CSRF initialization, token refresh, or logout.

### Access-token transport policy

- Only the `access_token` cookie is accepted as an access credential.
- `Authorization: Bearer <token>` headers are **ignored**.
- Sending a `refresh_token` value inside `access_token` fails JWT validation and returns `401`.

### Method-level authorization separation

URL matchers enforce **role** boundaries (`hasRole("ADMIN")`, `hasAnyRole("CLIENT", "ADMIN")`), while controller methods enforce **permission** authorities (`admin:read`, `admin:create`, `admin:update`, `admin:delete`, `client:read`, `client:create`, `client:update`, `client:delete`).

---

## 4. Nimbus JWT Creation & Validation

Implemented in `JwtConfig.java`, `JwtProperties.java`, and `JwtService.java`.

- **Algorithm:** `HS256` (`MacAlgorithm.HS256`) using `ImmutableSecret<SecretKey>` and `NimbusJwtEncoder` / `NimbusJwtDecoder`.
- **Key validation:** `JWT_SECRET` must be valid Base64 decoding to at least **32 bytes (256 bits)**; startup fails otherwise.
- **Issued claims (`JwtService.issueAccessToken`):**
  - Header: `alg: HS256`, `typ: JWT`
  - `iss`, `aud`, `sub` (username), `jti` (random UUID), `iat`, `nbf`, `exp` (default `iat + 300s`)
  - `role` (e.g. `USER`), `authorities` (list of granted authority strings), `token_type: "ACCESS"`
- **Validators (`JwtConfig.jwtDecoder`):**
  - `JwtTimestampValidator(Duration.ofSeconds(30))` — **30-second clock-skew tolerance** on `exp`/`nbf`
  - `JwtIssuerValidator(properties.getIssuer())`
  - `JwtTypeValidator.jwt()` (`typ=JWT`)
  - Audience validator (`aud` must contain configured `audience`)
  - `token_type` claim validator (must equal `"ACCESS"`)
- **Zero database lookup:** `jwtDecoder` accepts only `JwtProperties` — it has no dependency on `TokenRepository` or `UserRepository`.

---

## 5. Access-Token Cookie Implementation

`AccessTokenCookieService.java`:

- Cookie name: `access_token`
- Value: signed HS256 JWT
- `HttpOnly`: `true`
- `Path`: `/api/v1` (configurable via `AUTH_ACCESS_COOKIE_PATH`)
- `Max-Age`: matches `application.security.jwt.secret-key.expiration` (default 300 seconds / 5 minutes)
- `Secure` & `SameSite`: from `AUTH_COOKIE_SECURE` and `AUTH_COOKIE_SAME_SITE`
- Host-only (no `Domain` attribute)
- Cleared on logout and reuse detection using `Max-Age=0` with the same `Path`, `Secure`, `SameSite`, and `HttpOnly` attributes.

---

## 6. Opaque Refresh-Token Creation & Rotation

`TokenHashService.java`, `RefreshCookieService.java`, and `AuthenticationService.java`:

- **Token generation:** `SecureRandom` generates **48 random bytes**, URL-safe Base64-encoded without padding (64 characters).
- **Cookie name:** `refresh_token`
- **`HttpOnly`:** `true`
- **`Path`:** `/api/v1/auth` (configurable via `AUTH_COOKIE_PATH`) so the browser never sends it to non-auth endpoints.
- **`Max-Age`:** matches `application.security.jwt.refresh-token.expiration` (default 604,800 seconds / 7 days).
- **Rotation (`AuthenticationService.refreshToken`):**
  1. Extracts raw token from `refresh_token` cookie (clears cookies and returns `401` if missing).
  2. Computes SHA-256 hex digest.
  3. Loads the record with `LockModeType.PESSIMISTIC_WRITE` (`findForUpdateByTokenHashAndCategory`).
  4. Checks reuse/revocation and expiry.
  5. Revokes active refresh tokens in the same `family_id`.
  6. Generates a new access JWT and a new opaque refresh token in the same `family_id`, storing only the new token's SHA-256 hash.
  7. Marks the previous token `expired = true`, `revoked = true`, `revokedAt = now`, `replacedById = newRefresh.id`.
  8. Sets both new `HttpOnly` cookies and returns `{ name, role, expires_in }` only (no tokens in JSON).

---

## 7. Refresh-Token Hashing & Reuse Detection

- Only the lowercase 64-character **SHA-256 hex digest** (`token.token_hash`) is persisted for newly issued refresh tokens. The legacy `token.token` column is always left `null` for new rows.
- Because `findForUpdateByTokenHashAndCategory` acquires a PostgreSQL `FOR UPDATE` row lock, two concurrent refresh requests presenting the same token cannot both succeed:
  - Request 1 commits the rotation and sets `revoked = true` and `replacedById`.
  - Request 2 reads the updated row, detects `storedToken.isRevoked() || storedToken.getReplacedById() != null`, logs a warning containing only the `familyId` (never raw tokens or hashes), revokes the **entire token family**, clears both cookies, and returns `401`.
- Note: `@Transactional(noRollbackFor = InvalidTokenException.class)` ensures the family revocation commits even though `InvalidTokenException` is thrown to return `401`.
- Browser tabs prevent accidental races using Web Locks (`spring-security-jwt:auth-refresh`) in Angular — server-side reuse detection is intentionally **not** weakened.

---

## 8. CSRF Implementation

- `CookieCsrfTokenRepository.withHttpOnlyFalse()` sets `XSRF-TOKEN` (`HttpOnly=false`, `Path=/`).
- `SpaCsrfTokenRequestHandler` bridges SPA header tokens (`X-XSRF-TOKEN`) and BREACH-protected XOR tokens.
- `GET /api/v1/auth/csrf` calls `csrfToken.getToken()` to force cookie emission and returns `204 No Content` with `Cache-Control: no-store`.
- CSRF is enforced on **all** `POST`, `PUT`, `PATCH`, and `DELETE` endpoints, including `/auth/login`, `/auth/register`, `/auth/refresh-token`, `/auth/logout`, `/client`, and `/admin/**`. Missing or mismatched CSRF returns `403 Forbidden`.

---

## 9. Cookie Settings for Development and Production

| Setting | `dev` (`application-dev.yml`) | `prod` (`application-prod.yml`) |
| --- | --- | --- |
| `access_token` | `HttpOnly`, `Path=/api/v1`, `Max-Age=300`, `Secure=false`, `SameSite=Lax` | `HttpOnly`, `Path=/api/v1`, `Max-Age=300`, `Secure=true`, `SameSite=Strict` |
| `refresh_token` | `HttpOnly`, `Path=/api/v1/auth`, `Max-Age=604800`, `Secure=false`, `SameSite=Lax` | `HttpOnly`, `Path=/api/v1/auth`, `Max-Age=604800`, `Secure=true`, `SameSite=Strict` |
| `XSRF-TOKEN` | `HttpOnly=false`, `Path=/`, `Secure=false`, `SameSite=Lax` | `HttpOnly=false`, `Path=/`, `Secure=true`, `SameSite=Strict` |
| Fail-fast validation | — | `ProductionCookieSecurityValidator` rejects startup if `AUTH_COOKIE_SECURE=false` |
| Reverse proxy headers | — | `server.forward-headers-strategy: native` |
| Error disclosure | Default | `include-message: never`, `include-binding-errors: never`, `include-stacktrace: never`, `include-exception: false` |

Deploy Angular and the API behind a **same-origin reverse proxy over HTTPS** in production. Cross-origin cookie/CSRF topologies require deliberate changes to `SameSite`, CORS, and CSRF token delivery.

---

## 10. Security Configuration Responsibilities

| Class | Responsibility |
| --- | --- |
| `SecurityConfiguration` | Filter chain, CORS, CSRF matcher override, headers, RBAC URL rules, cookie-only `BearerTokenResolver`, logout handler |
| `SpaCsrfTokenRequestHandler` | Plain header / XOR parameter CSRF resolution for SPA cookie CSRF |
| `JwtProperties` | Typed `@ConfigurationProperties` for secret, expiry, issuer, audience, cookies, cleanup cron/retention |
| `JwtConfig` | Nimbus `JwtEncoder` and stateless `JwtDecoder` with HS256, `typ`, `iss`, `aud`, `exp`/`nbf` (30s skew), `token_type=ACCESS` validators |
| `JwtService` | Signs 5-minute access JWTs and exposes `decode` |
| `AccessTokenCookieService` | Creates, extracts, and clears `access_token` `HttpOnly` cookie |
| `RefreshCookieService` | Creates, extracts, and clears `refresh_token` `HttpOnly` cookie |
| `ProductionCookieSecurityValidator` | Fails startup in `prod` profile if `AUTH_COOKIE_SECURE=false` |
| `ApplicationConfig` | `UserDetailsService`, `DaoAuthenticationProvider`, `AuthenticationManager`, single `BCryptPasswordEncoder` bean |
| `AdminBootstrapRunner` | Optional one-time `ADMIN` bootstrap only when both `BOOTSTRAP_ADMIN_USERNAME` and `BOOTSTRAP_ADMIN_PASSWORD` (≥ 12 chars) are set |

---

## 11. Controller and Service Responsibilities

### Controllers

- `AuthController` (`/auth`): `GET /csrf`, `POST /register`, `POST /login`, `POST /refresh-token`, `GET /me` (applies `Cache-Control: no-store` and `Pragma: no-cache` on token/CSRF endpoints).
- `UserController` (`/users`): `GET /users` (`admin:read` + URL `ROLE_ADMIN`).
- `AdminController` (`/admin`): demo CRUD endpoints plus `/dashboard/summary`, `/users` (paged search/filter), `/users/{id}`, `POST /users`, `PUT /users/{id}/role`, `DELETE /users/{id}`.
- `ClientController` (`/client`): `GET`/`POST`/`PUT`/`DELETE` (`client:*` + URL `ROLE_CLIENT` or `ROLE_ADMIN`).

### Services

- `AuthenticationService`: Public registration (`USER` only), login (revokes prior refresh tokens and starts a new family), refresh rotation with reuse detection, and `getCurrentUser`.
- `LogoutService`: `LogoutHandler` that revokes the refresh-token family and clears both auth cookies.
- `TokenHashService`: Generates 48-byte random opaque tokens and computes SHA-256 hex digests.
- `TokenCleanupService`: `@Scheduled` purge (default hourly) of expired or revoked refresh rows older than retention days.
- `UserService`: User listing, pagination/filtering, dashboard summary counts, admin user creation, role updates (revokes target's refresh tokens, blocks self-demotion), and user deletion (removes token rows, blocks self-deletion).

---

## 12. Database Entity and Repository Design

### `User` (`app_user`)

- `id` (`Integer`, sequence `app_user_seq`, `allocationSize = 50`)
- `username` (`String`, `NOT NULL`, unique constraint `uk_app_user_username`)
- `password` (`String`, `NOT NULL`, BCrypt hash, excluded from `toString()`)
- `role` (`Role` enum stored as `VARCHAR`, `NOT NULL`)
- One-to-many `tokens` (excluded from `toString()`)

### `Token` (`token`)

- `id` (`Long`, sequence `token_seq`, `allocationSize = 50`)
- `token` (`String`, legacy column, always `null` for new tokens, excluded from `toString()`)
- `token_hash` (`VARCHAR(64)`, SHA-256 hex digest of refresh token, excluded from `toString()`)
- `token_category` (`TokenCategory` enum `VARCHAR(16)`, `NOT NULL` — `REFRESH` for newly issued rows)
- `jti` (`VARCHAR(64)` — unused by stateless access path, indexed for schema compatibility)
- `family_id` (`VARCHAR(64)`)
- `issued_at`, `expires_at`, `revoked_at` (`TIMESTAMP WITH TIME ZONE` / `Instant`)
- `replaced_by_id` (`BIGINT`)
- `expired`, `revoked` (`BOOLEAN`, `NOT NULL`)
- `token_type` (`TokenType` enum `VARCHAR`, e.g. `BEARER`)
- `app_user_id` (`INTEGER`, FK to `app_user(id)`, `FetchType.LAZY`)
- Indexes: `idx_token_hash`, `idx_token_jti`, `idx_token_family_id`, `idx_token_user_id`, `idx_token_expires_at`

### Repositories

- `UserRepository`: `findByUsername`, `existsUserByUsername`, `countByRole`, case-insensitive username search/filter with pagination.
- `TokenRepository`: `findAllValidTokensByUser`, `findForUpdateByTokenHashAndCategory` (`PESSIMISTIC_WRITE`), `findByTokenHashAndTokenCategory`, `revokeTokenFamily`, `revokeAllUserTokens`, `deleteAllByUserId`, `deleteExpiredAndOldRevokedTokens`.

---

## 13. Role and Authority Model

Defined in `Role.java` and `Permission.java`:

| Role | Authorities |
| --- | --- |
| `USER` | `ROLE_USER` |
| `CLIENT` | `ROLE_CLIENT`, `client:read`, `client:create`, `client:update`, `client:delete` |
| `ADMIN` | `ROLE_ADMIN`, `admin:read`, `admin:create`, `admin:update`, `admin:delete`, `client:read`, `client:create`, `client:update`, `client:delete` |

Public `POST /api/v1/auth/register` rejects `role: "ADMIN"` and `role: "CLIENT"` with `403 Forbidden`. Privileged accounts are created only via `AdminBootstrapRunner` (env vars) or an authenticated `ADMIN` calling `POST /api/v1/admin/users`.

---

## 14. Admin APIs

| Method | Path | Authority | Request / Response |
| --- | --- | --- | --- |
| `GET` | `/api/v1/admin/dashboard/summary` | `ROLE_ADMIN` + `admin:read` | `{ totalUsers, roleCounts: { USER, ADMIN, CLIENT } }` |
| `GET` | `/api/v1/admin/users` | `ROLE_ADMIN` + `admin:read` | Query: `search`, `role`, `page` (0), `size` (10, max 100) → `PagedResponse<UserResponse>` |
| `GET` | `/api/v1/admin/users/{id}` | `ROLE_ADMIN` + `admin:read` | `UserResponse` (`404` if missing) |
| `POST` | `/api/v1/admin/users` | `ROLE_ADMIN` + `admin:create` | Body: `{ username (3–100), password (8–128), role }` → `201 Created` (`409` duplicate) |
| `PUT` | `/api/v1/admin/users/{id}/role` | `ROLE_ADMIN` + `admin:update` | Body: `{ role }` → revokes target's refresh tokens (`400` if self-demotion) |
| `DELETE` | `/api/v1/admin/users/{id}` | `ROLE_ADMIN` + `admin:delete` | Deletes token rows + user → `204 No Content` (`400` if self-deletion) |

Password hashes are never included in `UserResponse`.

---

## 15. Environment-Variable Reference

All configuration lives in `application.yml`, `application-dev.yml`, and `application-prod.yml`. See `.env.example` for a safe template.

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `SERVER_PORT` | No | `8080` | HTTP server port |
| `SPRING_PROFILES_ACTIVE` | No | `dev` | `dev` or `prod` |
| `DB_URL` | Yes | — | JDBC PostgreSQL connection URL |
| `DB_USERNAME` | Yes | — | PostgreSQL username |
| `DB_PASSWORD` | Yes | — | PostgreSQL password |
| `JWT_SECRET` | Yes | — | Base64 HS256 secret (≥ 32 decoded bytes) |
| `JWT_ISSUER` | No | `spring-security-jwt` | JWT `iss` claim |
| `JWT_AUDIENCE` | No | `spring-security-jwt-angular` | JWT `aud` claim |
| `JWT_EXPIRATION_MS` | No | `300000` | Access JWT expiry (5 minutes) |
| `JWT_REFRESH_EXPIRATION_MS` | No | `604800000` | Refresh token expiry (7 days) |
| `AUTH_COOKIE_SECURE` | No | `true` (base/`prod`), `false` (`dev`) | `Secure` cookie flag (forced `true` in `prod`) |
| `AUTH_COOKIE_SAME_SITE` | No | `Lax` (base/`dev`), `Strict` (`prod`) | Cookie `SameSite` attribute |
| `AUTH_ACCESS_COOKIE_PATH` | No | `/api/v1` | Path for `access_token` |
| `AUTH_COOKIE_PATH` | No | `/api/v1/auth` | Path for `refresh_token` |
| `CORS_ALLOWED_ORIGINS` | Yes in `prod` | `http://localhost:4200` (`dev`) | Comma-separated exact origins without trailing slashes |
| `TOKEN_CLEANUP_CRON` | No | `0 0 * * * *` | Cron schedule for `TokenCleanupService` |
| `TOKEN_CLEANUP_RETENTION_DAYS` | No | `7` | Days before old expired/revoked tokens are purged |
| `BOOTSTRAP_ADMIN_USERNAME` | No | empty | Initial admin username (optional) |
| `BOOTSTRAP_ADMIN_PASSWORD` | No | empty | Initial admin password (≥ 12 chars if set) |

---

## 16. Database Setup

Create the PostgreSQL database before starting the application:

```sql
CREATE DATABASE "spring-security-jwt";
```

---

## 17. Hibernate Schema Behavior by Profile

| Profile | `ddl-auto` | `generate-ddl` | Behavior |
| --- | --- | --- | --- |
| `dev` (`application-dev.yml`) | `update` | `true` | Automatically creates/updates tables, sequences, constraints, and indexes on local startup without dropping data |
| `test` (`application-test.yml`, H2) | `update` | `true` | Auto-creates schema in H2 PostgreSQL compatibility mode |
| `test-postgres` (`application-test-postgres.yml`) | `update` | `true` | Auto-creates schema in the PostgreSQL test database |
| `prod` (`application-prod.yml`) | `validate` | `false` | Never alters schema; fails startup if tables, columns, sequences, or constraints do not match entities |

**Note:** Flyway is intentionally not used in this project.

---

## 18. Production Database Initialization

Against an **empty** production PostgreSQL database, execute the following DDL (matching `User.java` and `Token.java`) **before** starting the application with `SPRING_PROFILES_ACTIVE=prod`:

```sql
CREATE SEQUENCE IF NOT EXISTS app_user_seq START WITH 1 INCREMENT BY 50;
CREATE SEQUENCE IF NOT EXISTS token_seq START WITH 1 INCREMENT BY 50;

CREATE TABLE IF NOT EXISTS app_user (
    id INTEGER NOT NULL,
    username VARCHAR(255) NOT NULL,
    password VARCHAR(255) NOT NULL,
    role VARCHAR(255) NOT NULL,
    CONSTRAINT pk_app_user PRIMARY KEY (id),
    CONSTRAINT uk_app_user_username UNIQUE (username)
);

CREATE TABLE IF NOT EXISTS token (
    id BIGINT NOT NULL,
    token VARCHAR(255),
    token_hash VARCHAR(64),
    token_category VARCHAR(16) NOT NULL,
    jti VARCHAR(64),
    family_id VARCHAR(64),
    issued_at TIMESTAMP WITH TIME ZONE,
    expires_at TIMESTAMP WITH TIME ZONE,
    revoked_at TIMESTAMP WITH TIME ZONE,
    replaced_by_id BIGINT,
    expired BOOLEAN NOT NULL,
    revoked BOOLEAN NOT NULL,
    token_type VARCHAR(255),
    app_user_id INTEGER,
    CONSTRAINT pk_token PRIMARY KEY (id),
    CONSTRAINT fk_token_app_user FOREIGN KEY (app_user_id) REFERENCES app_user (id)
);

CREATE INDEX IF NOT EXISTS idx_token_hash ON token (token_hash);
CREATE INDEX IF NOT EXISTS idx_token_jti ON token (jti);
CREATE INDEX IF NOT EXISTS idx_token_family_id ON token (family_id);
CREATE INDEX IF NOT EXISTS idx_token_user_id ON token (app_user_id);
CREATE INDEX IF NOT EXISTS idx_token_expires_at ON token (expires_at);
```

Because `Hibernate` queries `information_schema.sequences` unqualified on PostgreSQL, run each application instance in its own dedicated PostgreSQL database rather than sharing multiple copies of the same schema across sibling schemas in one database.

---

## 19. Running the Backend

### Windows PowerShell

```powershell
# From repository root: load local gitignored env file
Get-Content .\spring-security-jwt-angular.env | ForEach-Object {
  if ($_ -match '^([^#=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim()) }
}
cd spring-security-jwt
.\mvnw.cmd spring-boot:run
```

### macOS / Linux

```bash
# From repository root: load local gitignored env file
set -a && source spring-security-jwt-angular.env && set +a
cd spring-security-jwt
./mvnw spring-boot:run
```

For production, set `SPRING_PROFILES_ACTIVE=prod`, HTTPS termination, `AUTH_COOKIE_SECURE=true`, `AUTH_COOKIE_SAME_SITE=Strict`, and exact `CORS_ALLOWED_ORIGINS`.

---

## 20. Maven Test Commands

```powershell
# Windows
cd spring-security-jwt
.\mvnw.cmd clean verify
```

```bash
# macOS / Linux
cd spring-security-jwt
./mvnw clean verify
```

Tests run:
- `TokenLifecycleUnitTest` — default TTL/cookie settings, `JWT_SECRET` validation, stateless `JwtDecoder` verification, `ProductionCookieSecurityValidator`, SHA-256 token hashing, safe `AuthenticationResponse` shape
- `SecurityIntegrationTest` — H2 (`MODE=PostgreSQL`) full MockMvc security matrix, CSRF enforcement, refresh rotation/reuse, logout trade-off, RBAC + fine-grained permission boundaries, and expired/malformed access cookie handling on public auth endpoints

---

## 21. PostgreSQL Integration-Test Instructions

`PostgresIntegrationTest` and `PostgresFreshSchemaTest` run automatically when `POSTGRES_TEST_JDBC_URL` is set:

```powershell
$env:POSTGRES_TEST_JDBC_URL = "jdbc:postgresql://localhost:5432/security_jwt_test"
$env:POSTGRES_TEST_USERNAME = "ci_test"
$env:POSTGRES_TEST_PASSWORD = "<ephemeral-test-password>"
.\mvnw.cmd clean verify
```

```bash
export POSTGRES_TEST_JDBC_URL="jdbc:postgresql://localhost:5432/security_jwt_test"
export POSTGRES_TEST_USERNAME="ci_test"
export POSTGRES_TEST_PASSWORD="<ephemeral-test-password>"
./mvnw clean verify
```

`PostgresIntegrationTest` verifies:
- `READ_COMMITTED` isolation on real PostgreSQL
- `concurrentRefreshTokenRotationAllowsOnlyOneWinnerAndRevokesFamily` (two competing threads racing on the same refresh token; exactly one succeeds with `200`, the other triggers `401` reuse detection and revokes the family)
- RBAC matrix, role-update refresh revocation, and user-deletion refresh revocation

`PostgresFreshSchemaTest` creates a temporary isolated database (`fresh_jpa_<uuid>`, dropped with `WITH (FORCE)` in `finally`) so Hibernate's unqualified `information_schema.sequences` check is unaffected by tables/sequences created in `public` by `PostgresIntegrationTest`. The test database user must have `CREATEDB` privilege (the default for `POSTGRES_USER` in CI).

---

## 22. Postman / curl Testing Examples

This API uses **cookies + CSRF**, not `Authorization: Bearer`.

Use a single hostname consistently (`localhost` ≠ `127.0.0.1`) and enable cookie jars in curl (`-c cookies.txt -b cookies.txt`) or Postman's cookie manager.

### CSRF header requirement

| Request | `X-XSRF-TOKEN` required? |
| --- | --- |
| `GET /api/v1/auth/csrf`, `GET /api/v1/auth/me`, `GET /api/v1/admin/users` | No |
| `POST /api/v1/auth/login`, `POST /api/v1/auth/register` | **Yes** |
| `POST /api/v1/auth/refresh-token`, `POST /api/v1/auth/logout` | **Yes** |
| `POST`/`PUT`/`DELETE` on `/api/v1/admin/**`, `/api/v1/client` | **Yes** |

### 1. Get the CSRF cookie

```bash
curl -i -c cookies.txt http://localhost:8080/api/v1/auth/csrf
```

Read the `XSRF-TOKEN` value from `cookies.txt` (or Postman's Cookies panel) and export it as `XSRF_TOKEN`.

### 2. Log in

```bash
curl -i -b cookies.txt -c cookies.txt \
  -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -H "X-XSRF-TOKEN: ${XSRF_TOKEN}" \
  -d '{"username":"alice","password":"StrongPass123!"}'
```

Response (`200 OK`) sets `access_token` and `refresh_token` `HttpOnly` cookies and returns metadata only (`{ "name": "alice", "role": "USER", "expires_in": 300 }`).

### 3. Call `/auth/me`

```bash
curl -i -b cookies.txt http://localhost:8080/api/v1/auth/me
```

Do **not** send `Authorization: Bearer` — the backend intentionally ignores it.

### 4. Call an ADMIN endpoint

```bash
# Requires an ADMIN session cookie
curl -i -b cookies.txt "http://localhost:8080/api/v1/admin/users?page=0&size=10"

# Mutating ADMIN request requires X-XSRF-TOKEN
curl -i -b cookies.txt -c cookies.txt \
  -X POST http://localhost:8080/api/v1/admin/users \
  -H "Content-Type: application/json" \
  -H "X-XSRF-TOKEN: ${XSRF_TOKEN}" \
  -d '{"username":"bob","password":"StrongPass123!","role":"CLIENT"}'
```

### 5. Refresh the access token

```bash
curl -i -b cookies.txt -c cookies.txt \
  -X POST http://localhost:8080/api/v1/auth/refresh-token \
  -H "X-XSRF-TOKEN: ${XSRF_TOKEN}"
```

Both `access_token` and `refresh_token` cookies are rotated. Replaying the old `refresh_token` returns `401` and revokes the entire family.

### 6. Log out

```bash
curl -i -b cookies.txt -c cookies.txt \
  -X POST http://localhost:8080/api/v1/auth/logout \
  -H "X-XSRF-TOKEN: ${XSRF_TOKEN}"
```

Returns `204 No Content`, revokes the refresh-token family in PostgreSQL, and clears both auth cookies (`Max-Age=0`).

---

## 23. Security Limitations, Operational Notes & Credential Rotation Runbook

### Security limitations

- **Stateless access JWT revocation window:** Logout, role updates, and account deletion revoke/remove refresh tokens immediately, but an already-issued access JWT remains valid until its expiry (default 5 minutes + **30-second clock-skew tolerance** in `JwtTimestampValidator`).
- **Logging hygiene:** `application.yml` explicitly disables `debug`/`trace`/`show-sql` and sets `org.springframework.web`, `org.springframework.security`, `org.springframework.core.env`, `org.hibernate.SQL`, and `org.hibernate.orm.connections.pooling` to `WARN`, with `org.hibernate.orm.jdbc.bind: OFF`, so ambient `DEBUG` environment variables cannot dump credentials, JDBC URLs, or raw tokens.
- **No rate limiting in app:** Apply login/registration rate limiting and lockout controls at your reverse proxy or API gateway.
- **`HttpOnly` visibility:** `HttpOnly` prevents JavaScript access via `document.cookie`, not inspection in browser developer tools.

### Credential Rotation Runbook

Earlier commits in the repository's public Git history contained the original JWT signing key and database credentials. **Treat those historical values as compromised** even though they have been removed from the current source tree.

> Deleting a secret from the current working tree does **not** remove it from Git history. Rewriting Git history and force-pushing is a separate coordinated operation — do **not** run it automatically without coordinating with every collaborator and fork owner.

Never commit, paste into issues/PRs, or log real secret values.

#### Step 1: Rotate `JWT_SECRET`

1. Generate a new cryptographically random Base64 secret (at least 32 decoded bytes; **48 bytes recommended**):
   ```bash
   openssl rand -base64 48
   ```
   Store the generated value directly in your secret manager (do not paste or print it into logs, tickets, or documentation).
2. Update `JWT_SECRET` in:
   - Your local gitignored `spring-security-jwt-angular.env`
   - Every deployment secret store / CI/CD environment variable
3. Restart the backend with the new `JWT_SECRET`.
4. **Impact:** All previously issued access JWTs signed with the old key immediately fail signature verification (`401`).

#### Step 2: Rotate `DB_PASSWORD`

1. Change the PostgreSQL application role's password through your database administration channel (e.g., managed DB console or interactive `psql` prompt so the password is not recorded in shell history):
   ```sql
   \password <app_db_user>
   ```
2. Update `DB_PASSWORD` in:
   - Your local gitignored `spring-security-jwt-angular.env`
   - Every deployment secret store / CI/CD environment variable
3. Restart the backend and verify startup succeeds and database queries work.
4. Confirm the old password is no longer accepted by PostgreSQL.
5. Never place actual passwords in committed SQL files, README examples, shell history, or application logs.

#### Step 3: Revoke Existing Refresh Sessions

Rotating `JWT_SECRET` alone does **not** invalidate opaque refresh tokens stored in PostgreSQL. Because historical DB credentials were exposed, revoke all active refresh-token rows in a controlled maintenance step so every user must re-authenticate:

```sql
-- Execute manually against the target database during the coordinated rotation window.
-- Inspect active refresh-token count first:
SELECT COUNT(*)
FROM token
WHERE token_category = 'REFRESH'
  AND (expired = FALSE OR revoked = FALSE);

-- Revoke all active refresh tokens (preserves rows for audit until cleanup runs):
UPDATE token
SET expired = TRUE,
    revoked = TRUE,
    revoked_at = NOW()
WHERE token_category = 'REFRESH'
  AND (expired = FALSE OR revoked = FALSE);
```

*(Optionally, to remove historical rows immediately during a full incident reset, review retention requirements before deleting from `token`.)*

#### Step 4: Verify Expected Impact

- Previously issued access JWTs are rejected immediately after the backend restarts with the new `JWT_SECRET`.
- Existing refresh cookies are rejected with `401` after active `REFRESH` rows in `token` are marked `expired = TRUE, revoked = TRUE`.
- All users must log in again to receive new access and refresh cookies signed/stored under the rotated credentials.
- Confirm `spring-security-jwt-angular.env` remains untracked (`git status`).
