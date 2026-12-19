# Modernization Report: Spring Security JWT + Angular

Date: 2026-12-19  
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
2. **Eliminated vulnerable JJWT (CVE-2026-142242)**: Removed JJWT completely and replaced with Spring Security OAuth2 Resource Server backed by Nimbus JOSE + JWT with explicit `HS256` algorithm, `typ=JWT`, `iss`, `aud`, `exp`/`nbf` (30s skew), `token_type=ACCESS`, and database `jti` revocation checks.
3. **Closed public ADMIN/CLIENT registration privilege escalation**: Public `POST /api/v1/auth/register` strictly assigns `Role.USER` and rejects requests for `ADMIN` or `CLIENT` with `403 Forbidden`. Added protected `POST /api/v1/admin/users` (requires `ROLE_ADMIN` + `admin:create`) and optional env-only `AdminBootstrapRunner` (disabled unless both env vars are provided with ≥ 12-char password).
4. **Input validation & duplicate race protection**: Added Jakarta Bean Validation on all auth/admin request DTOs, unique index `uk_app_user_username`, and `DataIntegrityViolationException` handling returning `409 Conflict`.
5. **Hardened token lifecycle**:
   - Short-lived access JWTs (15m default, down from 24h)
   - Opaque cryptographically random refresh tokens (`SecureRandom`, 48 bytes) stored strictly as SHA-256 hashes (never raw tokens in DB)
   - Atomic single-use rotation with `PESSIMISTIC_WRITE` row locking
   - Reuse detection revoking the entire token family immediately
   - Scheduled hourly cleanup (`TokenCleanupService`) for old expired/revoked tokens
6. **HttpOnly cookies & CSRF protection**: Refresh tokens delivered via `HttpOnly` cookie (`Path=/api/v1/auth`, `Secure` configurable and `true` in `prod`, `SameSite=Lax` in `dev` / `Strict` in `prod`). Implemented `CookieCsrfTokenRepository.withHttpOnlyFalse()` with `SpaCsrfTokenRequestHandler` enforcing CSRF on `/auth/refresh-token` and `/auth/logout`.
7. **Fixed logout endpoint**: Corrected `logoutUrl("/api/v1/auth/logout")` (which previously doubled to `/api/v1/api/v1/auth/logout` under context path `/api/v1`) to `/auth/logout`, revoking both access and refresh token family and clearing the refresh cookie (`204 No Content`).
8. **Password & error-handling hardening**: Single `PasswordEncoder` bean (`BCryptPasswordEncoder` preserving legacy hashes), excluded password/token fields from `toString()`, changed failed login status from `404` to generic `401 Unauthorized`, and added security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: strict-origin-when-cross-origin`).
9. **Database schema management (no Flyway)**: Uses Hibernate `ddl-auto: update` in `dev` and test profiles (creating tables, sequences, constraints, and indexes automatically on an empty DB without dropping data on restart) and keeps `prod` strictly at `ddl-auto: validate` (with initialization DDL documented in `README.md`).
10. **Console logging hardening**: Explicitly sets `debug: false`, `trace: false`, `spring.jpa.show-sql: false`, and safe logger levels (`org.springframework.web: WARN`, `org.springframework.security: WARN`, `org.springframework.core.env: WARN`, `org.hibernate.SQL: WARN`, `org.hibernate.orm.jdbc.bind: OFF`, `org.hibernate.orm.connections.pooling: WARN`), plus `@ToString(exclude = "accessToken")` on `AuthenticationResponse`, so ambient `DEBUG` environment variables cannot expose JDBC URLs, JWTs, CSRF tokens, or auth DTOs.
11. **Frontend security fixes**:
    - Removed `{{ validateForm.value | json }}` plaintext password leaks from Login and Register templates
    - Removed public role selector from `RegisterComponent`
    - Eliminated `localStorage` storage of tokens and mutable roles; moved access token & session state strictly to in-memory Angular signals restored via silent refresh
    - Consolidated duplicate interceptors into a single functional `authInterceptor` with single-flight refresh on `401` and no logout on unrelated public requests
    - Fixed `/signup` route guard (`noAuthGuard` instead of `authGuard`)
    - Removed unverified external CDN `bootstrap-grid.min.css` link from `index.html`
    - Added working `proxy.conf.json` and Angular `environments/` configuration

---

## 3. API & Backwards Compatibility

| Endpoint | Status | Notes |
| --- | --- | --- |
| `POST /api/v1/auth/register` | Compatible (hardened) | Still accepts `{ username, password }` or `role: "USER"`. Rejects `ADMIN`/`CLIENT` with `403`, duplicates with `409`, invalid input with `400`. |
| `POST /api/v1/auth/login` | Compatible (hardened) | Returns `{ access_token, token_type, expires_in, name, role }`. Returns `401` (was `404`) on invalid credentials. |
| `POST /api/v1/auth/refresh-token` | **Breaking (security)** | Reads opaque refresh token from `HttpOnly` cookie and requires `X-XSRF-TOKEN` CSRF header instead of accepting raw refresh JWT in `Authorization: Bearer`. |
| `POST /api/v1/auth/logout` | Fixed | Previously broken at `/api/v1/api/v1/auth/logout`; now works at `/api/v1/auth/logout`, requires CSRF header, returns `204`. |
| `GET /api/v1/auth/me` | Added | Session restoration endpoint returning `{ id, username, role }`. |
| `GET /api/v1/auth/csrf` | Added | Issues `XSRF-TOKEN` cookie for SPAs. |
| `GET /api/v1/users` | Compatible | Returns `List<UserResponse>` (`id`, `username`, `role`) with no password hashes. |
| `/api/v1/admin` (`GET`/`POST`/`PUT`/`DELETE`) | Compatible | Allowed only for `ADMIN` with `admin:*` authorities. |
| `POST /api/v1/admin/users` | Added | Protected admin user creation endpoint. |
| `/api/v1/client` (`GET`/`POST`/`PUT`/`DELETE`) | Compatible | Method-level `@PreAuthorize("hasAuthority('client:*')")` allows `CLIENT` and `ADMIN` (matching existing repo behavior and `AccessComponent` UI). |

### Breaking Changes Summary
- `refresh_token` is no longer returned in JSON response bodies; it is sent solely in an `HttpOnly` cookie.
- Cookie-authenticated endpoints (`/auth/refresh-token`, `/auth/logout`) require the `X-XSRF-TOKEN` header matching the `XSRF-TOKEN` cookie.
- Public registration rejects privileged roles (`ADMIN`/`CLIENT`) with `403` and enforces username (3–100 chars) and password (8–128 chars) validation.
- Failed login returns `401 Unauthorized` instead of `404 Not Found`.
- Required environment variables (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET`) must be provided at startup; `JWT_SECRET` must be valid Base64 decoding to at least 32 bytes.

---

## 4. Test Results

### Backend (`spring-security-jwt/`)
Command: `.\mvnw.cmd clean verify` (JDK `25.0.5.1`)  
Result: **`BUILD SUCCESS`**
- `com.security.jwt.SecurityIntegrationTest`: **9 run, 0 failures, 0 errors, 0 skipped**
  - Public registration assigns `USER` and sets `HttpOnly` refresh cookie (SHA-256 hash only in DB)
  - Rejects `ADMIN` and `CLIENT` public registration (`403`)
  - Rejects duplicate username (`409`) and weak input (`400`)
  - Login success, failure (`401`), and `/auth/me`
  - Rejects expired JWT, invalid issuer, invalid audience, wrong `token_type` claim, and tampered JWT (`401`)
  - Refresh token enforces CSRF (`403`), rotates atomically, detects reuse, and revokes entire family (`401`)
  - Logout enforces CSRF (`403`), revokes access + refresh family, clears cookie (`204`)
  - RBAC enforcement for `USER`, `CLIENT`, `ADMIN`, and protected `POST /admin/users`
  - `TokenCleanupService` deletes only old expired/revoked tokens
- `com.security.jwt.TokenLifecycleUnitTest`: **4 run, 0 failures, 0 errors, 0 skipped**
- Total backend: **13/13 passed**

### Frontend (`angular/`)
- `npm run build` (production): **`SUCCESS`** (`719.97 kB` initial, `159.63 kB` estimated transfer, 0 errors, 0 warnings)
- `npm test -- --watch=false --browsers=ChromeHeadless`: **`TOTAL: 27 SUCCESS`** (27/27 passed across 12 spec files)

---

## 5. Vulnerability Scan Results

- **Backend JWT advisory (CVE-2026-142242)**: **Mitigated** by complete removal of JJWT (`io.jsonwebtoken:*` absent from dependency tree).
- **Spring Boot CVEs (CVE-2026-59463..59466)**: **Mitigated** by upgrading to Spring Boot `4.2.1`.
- **Frontend `npm audit --omit=dev`**: **`found 0 vulnerabilities`** (0 info/low/moderate/high/critical in production runtime dependencies).
- **Frontend `npm audit` (full incl. dev tooling)**: 20 transitive advisories (1 high in `tar <=8.0.1`, 19 moderate across `css-what`/`css-select`/`beasties`/`glob`/`minimatch`/`tuf-js` pulled transitively by `@angular/cli` / `@angular/build` / `karma`). None ship in the production bundle; monitor via Dependabot and future `@angular/cli` patches.

---

## 6. Files Changed

- **Root**: `.gitignore`, `.env.example`, `README.md`, `MODERNIZATION_AUDIT.md`, `MODERNIZATION_REPORT.md`, `spring-security-jwt-angular.env` (gitignored, local only)
- **CI**: `.github/workflows/backend-ci.yml`, `.github/workflows/frontend-ci.yml`, `.github/dependabot.yml`
- **Backend**: `pom.xml`, `application*.yml`, `SecurityApplication`, `ApplicationConfig`, `JwtProperties`, `JwtConfig`, `JwtService`, `SpaCsrfTokenRequestHandler`, `RefreshCookieService`, `SecurityConfiguration`, `AdminBootstrapRunner`, `AuthController`, `AdminController`, `CustomExceptonHandler`, `DuplicateUsernameException`, `ForbiddenRoleException`, `User`, `Token`, `TokenCategory`, `RegisterRequest`, `AuthenticationRequest`, `AuthenticationResponse`, `AdminCreateUserRequest`, `TokenRepository`, `TokenHashService`, `TokenCleanupService`, `AuthenticationService`, `LogoutService`, `UserService`, `SecurityIntegrationTest`, `PostgresIntegrationTest`, `PostgresFreshSchemaTest`, `TokenLifecycleUnitTest`, `application-test.yml`, `application-test-postgres.yml` (removed `JwtAuthentificationFilter`, `WebConfig`, empty `TestApplicationTests`, and Flyway migrations/dependencies)
- **Frontend**: `package.json`, `package-lock.json`, `angular.json`, `tsconfig.json`, `proxy.conf.json`, `environments/*`, `index.html`, `styles.css`, `main.ts`, `app.component.*`, models, `AuthService`, `RoleService`, `authInterceptor`, `authGuard`, `noAuthGuard`, `RoleDirective`, `NavbarComponent`, `LoginComponent`, `RegisterComponent`, `HomeComponent`, `AccessComponent`, and all 12 spec files (removed `TokenInterceptor`, `TokenExpiredServiceService`, duplicate `DestroyService`s)

---

## 7. Known Limitations & Follow-Up Recommendations

1. **Test database**: Backend integration tests run against H2 in PostgreSQL compatibility mode (`MODE=PostgreSQL`) so they execute reproducibly without Docker. Running the same suite against a live PostgreSQL instance (or Testcontainers in CI with Docker) is recommended before production rollout.
2. **Production PostgreSQL schema initialization**: Flyway was intentionally removed; `prod` stays at `ddl-auto: validate`. Run the initialization DDL documented in `README.md` before starting production against an empty database.
3. **End-to-end live verification**: Live browser testing against a running PostgreSQL + Spring Boot + Angular stack was not executed in this environment because no PostgreSQL database credentials/service were verified; run the manual smoke checklist in `README.md` against your local PostgreSQL instance.
4. **Original local JWT secret**: The original `JWT_SECRET` was preserved in gitignored `spring-security-jwt-angular.env` per request. Rotate it with a strong random Base64 key (`openssl rand -base64 48`) for any shared or production environment.
5. **Dev-only npm audit advisories**: `npm audit` reports 1 high (`tar`) and 19 moderate advisories solely inside build/test tooling (`@angular/cli`, `@angular/build`, `karma`). Keep Dependabot enabled to pick up upstream fixes.
6. **Maven wrapper version**: Existing `maven-wrapper.properties` still targets Maven `3.9.2` (which prints a JDK 25 jansi warning). Updating to `3.9.11`+ in a follow-up removes the console warning.
7. **Angular `Edit` button action**: Preserved as a placeholder in `HomeComponent` matching the original repository behavior.
8. **CI `npm ci` verification**: `package-lock.json` was regenerated cleanly by `npm install` on Angular 21.2.28; GitHub Actions workflows will run `npm ci` on push/PR.
