# Modernization Report: Spring Security JWT + Angular

Date: 2026-12-20  
Branch: `modernization/phase-1-platform-upgrade`  
Base branch: `main` (untouched)

---

## 1. Dependency Changes

### Backend (`spring-security-jwt/pom.xml`)
- **Java**: `21` → `25` LTS (tested on `25.0.5.1`)
- **Spring Boot Parent**: `3.5.10` → `4.2.1` (released 2026-12-17; addresses CVE-2026-59463 through CVE-2026-59466)
- **Spring Framework / Spring Security**: Boot-managed `7.1.x` / `7.2.x` (no manual overrides)
- **Jackson**: Boot-managed Jackson `3.x` (`tools.jackson.*`)
- **Added (Boot-managed)**:
  - `spring-boot-starter-webmvc` (modular Boot 4 starter)
  - `spring-boot-starter-validation`
  - `spring-boot-starter-oauth2-resource-server` (Nimbus JOSE + JWT)
  - `spring-boot-starter-webmvc-test` (test scope)
  - `com.h2database:h2` (test scope, PostgreSQL compatibility mode)
- **Replaced**: `spring-security-test` → `spring-boot-starter-security-test`
- **Removed**: `io.jsonwebtoken:jjwt-api`, `jjwt-impl`, `jjwt-jackson` (`0.12.3` — eliminates **CVE-2026-142242**)
- **Lombok**: Fixed invalid `<scope>annotationProcessor</scope>` to `<scope>provided</scope>` with `<annotationProcessorPaths>` in `maven-compiler-plugin`

### Frontend (`angular/package.json`)
- `@angular/animations`, `common`, `compiler`, `core`, `forms`, `platform-browser`, `router`: `15.2.x` → `21.2.28`
- `@angular/material`, `@angular/cdk`: `15.2.9` → `21.2.14`
- `@angular/build`, `@angular/cli`: `15.2.0` → `21.2.34` (migrated to `@angular/build:application`)
- `@angular/compiler-cli`: `15.2.0` → `21.2.28`
- `typescript`: `~4.9.4` → `~5.9.3`
- `zone.js`: `~0.12.0` → `~0.16.0`
- `tslib`: `^2.3.0` → `^2.8.1`
- Removed `jwt-decode` (session state is now server-verified)
- Removed `@angular/platform-browser-dynamic` and `@angular-devkit/build-angular`
- Updated Jasmine/Karma dev dependencies cleanly for Angular 21

---

## 2. Security Improvements

1. **Secrets externalization**: Removed hard-coded PostgreSQL password and JWT secret from `application.yml`. Replaced with environment variable placeholders and `dev`/`prod` profiles. Extracted original local values to gitignored `spring-security-jwt-angular.env` and added `.env.example` with safe placeholders.
2. **Eliminated vulnerable JJWT (CVE-2026-142242)**: Removed JJWT completely and replaced with Spring Security OAuth2 Resource Server backed by Nimbus JOSE + JWT with explicit `HS256` algorithm, `typ=JWT`, `iss`, `aud`, `exp`/`nbf` (30-second clock-skew tolerance), and `token_type=ACCESS` validation. Access JWTs are validated **statelessly without a database lookup** on each API request.
3. **Closed public ADMIN/CLIENT registration privilege escalation**: Public `POST /api/v1/auth/register` strictly assigns `Role.USER` and rejects requests for `ADMIN` or `CLIENT` with `403 Forbidden`. Added protected `POST /api/v1/admin/users` (requires `ROLE_ADMIN` + `admin:create`) and optional env-only `AdminBootstrapRunner` (disabled unless both env vars are provided with ≥ 12-char password).
4. **Input validation & duplicate race protection**: Added Jakarta Bean Validation on all auth/admin request DTOs, unique constraint `uk_app_user_username`, and `DataIntegrityViolationException` handling returning `409 Conflict`.
5. **Hardened token lifecycle**:
   - Short-lived access JWTs (**5 minutes** default, `300000` ms, + 30-second clock-skew tolerance) stored exclusively in an `HttpOnly` `access_token` cookie (`Path=/api/v1`); `Authorization: Bearer` headers are intentionally ignored
   - Opaque cryptographically random refresh tokens (`SecureRandom`, **48 bytes**, URL-safe Base64 without padding) stored strictly as **SHA-256 hex digests** in PostgreSQL (never raw tokens in DB), delivered via an `HttpOnly` `refresh_token` cookie (`Path=/api/v1/auth`, **7 days**)
   - Atomic single-use rotation with `PESSIMISTIC_WRITE` row locking
   - Reuse detection revoking the entire token family immediately (not weakened for browser concurrency)
   - Scheduled hourly cleanup (`TokenCleanupService`) for old expired/revoked tokens
6. **HttpOnly cookies, CSRF enforcement & public auth cookie isolation**: Both `access_token` and `refresh_token` are delivered exclusively via `HttpOnly` `Set-Cookie` headers (never in JSON responses). Implemented `CookieCsrfTokenRepository.withHttpOnlyFalse()` with `SpaCsrfTokenRequestHandler` and an `ObjectPostProcessor<CsrfFilter>` restoring `CsrfFilter.DEFAULT_CSRF_MATCHER` so CSRF is enforced on **every unsafe method** (login, registration, refresh, logout, client, and admin mutations). Public auth endpoints skip access-token cookie resolution so expired/malformed access cookies never block login, refresh, logout, or CSRF bootstrap.
7. **Fixed logout endpoint**: Corrected `logoutUrl("/api/v1/auth/logout")` (which previously doubled to `/api/v1/api/v1/auth/logout` under context path `/api/v1`) to `/auth/logout`, revoking the refresh-token family and clearing both `HttpOnly` cookies (`204 No Content`). Already-issued stateless access JWTs remain valid until expiry (5 minutes + up to 30s skew).
8. **Password & error-handling hardening**: Single `PasswordEncoder` bean (`BCryptPasswordEncoder` preserving legacy hashes), excluded password/token fields from `toString()`, changed failed login status from `404` to generic `401 Unauthorized`, and added security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`).
9. **Database schema management (no Flyway)**: Uses Hibernate `ddl-auto: update` in `dev` and test profiles and keeps `prod` strictly at `ddl-auto: validate` (with verified initialization DDL documented in `spring-security-jwt/Readme.md`). Fixed `PostgresFreshSchemaTest` to use an isolated temporary database so Hibernate 7's unqualified `information_schema.sequences` query is unaffected by sibling schemas.
10. **Console logging hardening**: Explicitly sets `debug: false`, `trace: false`, `spring.jpa.show-sql: false`, and safe logger levels (`org.springframework.web: WARN`, `org.springframework.security: WARN`, `org.springframework.core.env: WARN`, `org.hibernate.SQL: WARN`, `org.hibernate.orm.jdbc.bind: OFF`, `org.hibernate.orm.connections.pooling: WARN`) so ambient `DEBUG` environment variables cannot expose JDBC URLs, JWTs, CSRF tokens, or auth DTOs.
11. **Frontend security & cross-tab hardening**:
    - Removed `{{ validateForm.value | json }}` plaintext password leaks from Login and Register templates
    - Removed public role selector from `RegisterComponent`
    - Eliminated `localStorage` / `sessionStorage` storage of tokens and mutable roles; Angular signals store only non-sensitive metadata (`{ id?, username, role }`)
    - Consolidated duplicate interceptors into a single functional `authInterceptor` (`withCredentials: true`, `X-XSRF-TOKEN`, `SKIP_AUTH_REFRESH` bypass for session probe, single refresh + retry on `401`, no session clearing on public `401` or transient probe errors)
    - Implemented **cross-tab refresh coordination** in `AuthService` via the Web Locks API (`spring-security-jwt:auth-refresh`) + in-lock `GET /api/v1/auth/me` probe (failing safely with `CrossTabRefreshLockUnavailableError` if Web Locks are unavailable)
    - Added lazy-loaded `/admin` dashboard and `/admin/users` user-management screens backed by `/api/v1/admin/**`
    - Fixed `/signup` route guard (`noAuthGuard` instead of `authGuard`)
    - Removed unverified external CDN `bootstrap-grid.min.css` link from `index.html`
    - Added working `proxy.conf.json` and Angular `environments/` configuration

---

## 3. API & Backwards Compatibility

| Endpoint | Status | Notes |
| --- | --- | --- |
| `POST /api/v1/auth/register` | Compatible (hardened) | Accepts `{ username, password }` or `role: "USER"`. Rejects `ADMIN`/`CLIENT` with `403`, duplicates with `409`, invalid input with `400`. Sets `HttpOnly` auth cookies; returns `{ name, role, expires_in }` only (no tokens). Requires CSRF. |
| `POST /api/v1/auth/login` | **Breaking (security)** | Sets `HttpOnly` `access_token` and `refresh_token` cookies; returns `{ name, role, expires_in }` only (no tokens in JSON). Returns `401` (was `404`) on invalid credentials. Requires CSRF. |
| `POST /api/v1/auth/refresh-token` | **Breaking (security)** | Reads opaque refresh token from `HttpOnly` cookie and requires `X-XSRF-TOKEN` CSRF header instead of accepting raw refresh JWT in `Authorization: Bearer`. Rotates both cookies; returns metadata only. |
| `POST /api/v1/auth/logout` | Fixed | Previously broken at `/api/v1/api/v1/auth/logout`; now works at `/api/v1/auth/logout`, requires CSRF header, revokes refresh-token family, clears both cookies, returns `204`. |
| `GET /api/v1/auth/me` | Added | Session restoration endpoint returning `{ id, username, role }`. |
| `GET /api/v1/auth/csrf` | Added | Issues `XSRF-TOKEN` cookie (`204 No Content`). |
| `GET /api/v1/users` | **Breaking (security)** | Restricted to `ROLE_ADMIN` + `admin:read` (was any authenticated user). Returns `List<UserResponse>` (`id`, `username`, `role`) with no password hashes. |
| `/api/v1/admin` (`GET`/`POST`/`PUT`/`DELETE`) | Compatible | URL `hasRole("ADMIN")` + method `@PreAuthorize("hasAuthority('admin:*')")`. |
| `/api/v1/admin/dashboard/summary`, `/api/v1/admin/users/**` | Added | Admin dashboard summary, paged user listing/filtering, creation, role update (revokes refresh tokens), deletion (blocks self-demotion/self-deletion). |
| `/api/v1/client` (`GET`/`POST`/`PUT`/`DELETE`) | Compatible | URL `hasAnyRole("CLIENT", "ADMIN")` + method `@PreAuthorize("hasAuthority('client:*')")`. |

### Breaking Changes Summary
- Neither `access_token` nor `refresh_token` is returned in JSON response bodies; both are delivered strictly via `HttpOnly` cookies.
- `Authorization: Bearer` headers are intentionally ignored; the backend reads access JWTs solely from the `access_token` cookie.
- Every unsafe HTTP method (including `/auth/login`, `/auth/register`, `/auth/refresh-token`, `/auth/logout`, `/client`, and `/admin/**`) requires the `X-XSRF-TOKEN` header matching the `XSRF-TOKEN` cookie.
- `/api/v1/users` is restricted to `ADMIN` (`ROLE_ADMIN` + `admin:read`).
- Public registration rejects privileged roles (`ADMIN`/`CLIENT`) with `403` and enforces username (3–100 chars) and password (8–128 chars) validation.
- Failed login returns `401 Unauthorized` instead of `404 Not Found`.
- Required environment variables (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET`) must be provided at startup; `JWT_SECRET` must be valid Base64 decoding to at least 32 bytes.

---

## 4. Test Results

### Backend (`spring-security-jwt/`)
Command: `.\mvnw.cmd clean verify` (JDK `25.0.5.1`)  
Result: **`BUILD SUCCESS`**
- `com.security.jwt.SecurityIntegrationTest`: **12 run, 0 failures, 0 errors, 0 skipped**
  - CSRF endpoint sets `XSRF-TOKEN` without returning token in body
  - Public registration assigns `USER`, sets `HttpOnly` `access_token` and `refresh_token` cookies, omits tokens from JSON, persists SHA-256 refresh hash only, ignores `Authorization: Bearer`, and rejects refresh cookie used as access token
  - Rejects `ADMIN` and `CLIENT` public registration (`403`), duplicate username (`409`), and weak input (`400`)
  - Login success, failure (`401`), and CSRF enforcement on login/register
  - Rejects expired JWT, invalid issuer, invalid audience, wrong `token_type` claim, and tampered JWT (`401`)
  - Refresh token enforces CSRF (`403`), rotates both cookies atomically, detects reuse, and revokes entire family (`401`)
  - Logout enforces CSRF (`403`), revokes refresh family, clears both cookies (`204`), and documents stateless access-JWT trade-off
  - RBAC enforcement for `USER`, `CLIENT`, `ADMIN`, CSRF on mutations, self-demotion/self-deletion guards, and refresh revocation on role change or delete
  - Fine-grained method permissions vs URL role boundaries (`enforcesFineGrainedMethodPermissionsAndUrlRoleBoundaries`)
  - Expired or malformed `access_token` cookie does not block `/auth/login`, `/auth/refresh-token`, `/auth/logout`, or `/auth/csrf` (`expiredOrMalformedAccessCookieDoesNotBlockPublicAuthEndpoints`)
  - `TokenCleanupService` deletes only old expired/revoked tokens
- `com.security.jwt.TokenLifecycleUnitTest`: **8 run, 0 failures, 0 errors, 0 skipped**
- `com.security.jwt.PostgresFreshSchemaTest`: **1 skipped** (requires `POSTGRES_TEST_JDBC_URL`; updated to use an isolated temporary database to avoid Hibernate 7's unqualified `information_schema.sequences` collision in sibling schemas)
- `com.security.jwt.PostgresIntegrationTest`: **3 skipped** (requires `POSTGRES_TEST_JDBC_URL`; executed in Backend CI against `postgres:17-alpine`)
- Total backend executed locally: **20/20 passed** (4 PostgreSQL tests skipped because `POSTGRES_TEST_JDBC_URL` was not configured in this shell)

### Frontend (`angular/`)
- `npm run build` (production): **`SUCCESS`** (`656.29 kB` initial, `155.73 kB` estimated transfer, 0 errors, 0 warnings)
- `npm test -- --watch=false --browsers=ChromeHeadless`: **`TOTAL: 64 SUCCESS`** (64/64 passed, including cross-tab Web Locks coordination, single-tab refresh, lock release on success/failure, network/5xx probe error safety, unsupported Web Locks fail-safe, native `navigator.locks` smoke test, `SKIP_AUTH_REFRESH` bypass, and transient refresh error handling)

---

## 5. Vulnerability Scan Results

- **Backend JWT advisory (CVE-2026-142242)**: **Mitigated** by complete removal of JJWT (`io.jsonwebtoken:*` absent from dependency tree).
- **Spring Boot CVEs (CVE-2026-59463..59466)**: **Mitigated** by upgrading to Spring Boot `4.2.1`.
- **Frontend `npm audit --omit=dev`**: **`found 0 vulnerabilities`** (0 info/low/moderate/high/critical in production runtime dependencies).
- **Frontend `npm audit` (full incl. dev tooling)**: 20 transitive advisories (1 high in `tar <=8.0.1`, 19 moderate across `css-what`/`css-select`/`beasties`/`glob`/`minimatch`/`tuf-js` pulled transitively by `@angular/cli` / `@angular/build` / `karma`). None ship in the production bundle; monitor via Dependabot and future `@angular/cli` patches.

---

## 6. Files Changed

- **Root**: `.gitignore`, `.env.example`, `README.md`, `SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md`, `MODERNIZATION_AUDIT.md`, `MODERNIZATION_REPORT.md`, `spring-security-jwt-angular.env` (gitignored, local only)
- **CI**: `.github/workflows/backend-ci.yml`, `.github/workflows/frontend-ci.yml`, `.github/dependabot.yml`
- **Backend**: `Readme.md`, `pom.xml`, `application*.yml`, `SecurityApplication`, `ApplicationConfig`, `JwtProperties`, `JwtConfig`, `JwtService`, `SpaCsrfTokenRequestHandler`, `AccessTokenCookieService`, `RefreshCookieService`, `ProductionCookieSecurityValidator`, `SecurityConfiguration`, `AdminBootstrapRunner`, `AuthController`, `AdminController`, `ClientController`, `UserController`, `CustomExceptonHandler`, `DuplicateUsernameException`, `ForbiddenRoleException`, `User`, `Token`, `TokenCategory`, `RegisterRequest`, `AuthenticationRequest`, `AuthenticationResponse`, `AdminCreateUserRequest`, `AdminUpdateRoleRequest`, `TokenRepository`, `TokenHashService`, `TokenCleanupService`, `AuthenticationService`, `LogoutService`, `UserService`, `SecurityIntegrationTest`, `PostgresIntegrationTest`, `PostgresFreshSchemaTest`, `TokenLifecycleUnitTest`, `application-test.yml`, `application-test-postgres.yml` (removed `JwtAuthentificationFilter`, `WebConfig`, empty `TestApplicationTests`, and Flyway migrations/dependencies)
- **Frontend**: `README.md`, `package.json`, `package-lock.json`, `angular.json`, `tsconfig.json`, `proxy.conf.json`, `environments/*`, `index.html`, `styles.css`, `main.ts`, `app.component.*`, `core/http/auth-http-context.ts`, models, `AuthService`, `AdminService`, `RoleService`, `authInterceptor`, `authGuard`, `noAuthGuard`, `adminGuard`, `RoleDirective`, `NavbarComponent`, `LoginComponent`, `RegisterComponent`, `DashboardComponent`, `ProfileComponent`, `AdminDashboardComponent`, `AdminUsersComponent`, `HomeComponent`, `AccessComponent`, and all spec files (removed `TokenInterceptor`, `TokenExpiredServiceService`, duplicate `DestroyService`s)

---

## 7. Known Limitations & Follow-Up Recommendations

1. **Local PostgreSQL tests**: `PostgresIntegrationTest` and `PostgresFreshSchemaTest` require `POSTGRES_TEST_JDBC_URL`, `POSTGRES_TEST_USERNAME`, and `POSTGRES_TEST_PASSWORD`; they were skipped in this local run (20/20 H2 + unit tests passed) and run automatically against `postgres:17-alpine` in Backend CI.
2. **Production PostgreSQL schema initialization**: Flyway was intentionally removed; `prod` stays at `ddl-auto: validate`. Run the initialization DDL documented in [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md#production-database-initialization) before starting production against an empty database.
3. **Stateless access-JWT revocation window**: Access JWTs remain valid until expiry (default 5 minutes + 30-second clock-skew tolerance in `JwtTimestampValidator`) even after logout, role changes, or account deletion.
4. **Cross-tab Web Locks requirement**: Multi-tab coordination requires `navigator.locks` (modern browsers over HTTPS or `http://localhost`). When unavailable, Angular fails safely with `CrossTabRefreshLockUnavailableError` instead of permitting concurrent refresh-token rotation.
5. **Historical credentials rotation**: Original JWT signing key and database credentials committed in earlier public Git history must be treated as compromised and rotated using the [Credential Rotation Runbook](spring-security-jwt/Readme.md#credential-rotation-runbook).
6. **Dev-only npm audit advisories**: `npm audit` reports advisories solely inside build/test tooling (`@angular/cli`, `@angular/build`, `karma`), not production runtime dependencies. Keep Dependabot enabled to pick up upstream fixes.
7. **Maven wrapper version**: Existing `maven-wrapper.properties` still targets Maven `3.9.2` (which prints a JDK 25 jansi warning). Updating to `3.9.11`+ in a follow-up removes the console warning.
8. **CI `npm ci` verification**: `package.json` and `package-lock.json` were not modified in this hardening pass; Frontend CI runs `npm ci` on push/PR.
