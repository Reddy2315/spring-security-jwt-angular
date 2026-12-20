# Modernization Audit: Spring Security JWT + Angular

> **Historical Baseline Document:** This audit captures the **pre-modernization** state of the repository before the upgrade to Java 25, Spring Boot 4.2.1, Angular 21.2, and `HttpOnly`-cookie authentication. Some initial migration targets below (such as Flyway, 15-minute access tokens, JSON access tokens, and per-request DB `jti` checks) were intentionally superseded during implementation. For the current architecture, see [README.md](README.md), [SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md](SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md), and [MODERNIZATION_REPORT.md](MODERNIZATION_REPORT.md).

Audit date: 2026-12-19  
Repository: `https://github.com/Reddy2315/spring-security-jwt-angular`  
Branch: `modernization/phase-1-platform-upgrade`

---

## 1. Existing Architecture

The repository is a monorepo with two subprojects:

- **Backend (`spring-security-jwt/`)**: Java 21, Spring Boot `3.5.10`, Spring Web MVC, Spring Security 6, Spring Data JPA (Hibernate), PostgreSQL driver, Lombok, and JJWT `0.12.3`. Servlet context path is `/api/v1` on port `8080`.
- **Frontend (`angular/`)**: Angular `15.2.x` standalone components, Angular Material/CDK `15.2.9`, `jwt-decode` `3.1.2`, RxJS `7.8.x`, TypeScript `4.9.4`, Zone.js `0.12.0`, Karma/Jasmine tests.

### Backend structure
- Entry point: `com.security.jwt.SecurityApplication`
- Config: `ApplicationConfig`, `SecurityConfiguration`, `JwtService`, `JwtAuthentificationFilter`, `WebConfig`
- Controllers: `AuthController`, `UserController`, `AdminController`, `ClientController`
- Services: `AuthenticationService`, `UserService`, `LogoutService`
- Entities & enums: `User` (`app_user`), `Token`, `Role`, `Permission`, `TokenType`
- Repositories: `UserRepository`, `TokenRepository`
- DTOs/Requests: `AuthenticationRequest`, `AuthenticationResponse`, `RegisterRequest`, `UserResponse`
- Exceptions: `CustomExceptonHandler`, `InvalidTokenException`
- Tests: `TestApplicationTests` (empty `@SpringBootTest` class with zero test methods)

### Frontend structure
- Bootstrap: `src/main.ts` (`bootstrapApplication` with routes, `AuthInterceptor`, `provideHttpClient(withInterceptorsFromDi())`)
- Core: `AuthService`, `RoleService`, `TokenExpiredServiceService`, `DestroyService`, `UserGuard`, `NoAuthGuard`, `AuthInterceptor`, `TokenInterceptor` (no-op duplicate), models
- Shared: `NavbarComponent`, `RoleDirective`, duplicate `DestroyService`
- Features: `HomeComponent`, `AccessComponent`, `LoginComponent`, `RegisterComponent`

---

## 2. Existing Endpoints

All backend endpoints are served under servlet context path `/api/v1`:

| Method | Effective Path | Access | Notes |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | Public | Accepts `{ username, password, role }`. Returns `AuthenticationResponse` (`access_token`, `refresh_token`, `name`, `role`). Returns `400` if username exists. |
| `POST` | `/api/v1/auth/login` | Public | Accepts `{ username, password }`. Returns `AuthenticationResponse`. Returns `404` on auth failure. |
| `POST` | `/api/v1/auth/refresh-token` | Public (Bearer refresh token) | Reads `Authorization: Bearer <refresh>`. Writes JSON directly via Jackson `ObjectMapper`. Does **not** rotate refresh token or verify DB revocation. |
| `POST` | `/api/v1/auth/logout` | Intended logout | **Misconfigured**: `logoutUrl("/api/v1/auth/logout")` inside context path `/api/v1` resolves to `/api/v1/api/v1/auth/logout`. |
| `GET` | `/api/v1/users` | Authenticated (any role) | Returns `List<UserResponse>` (`id`, `username`, `role`). |
| `GET` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:read` | Returns `"GET:: admin controller"` |
| `POST` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:create` | Returns `"POST:: ADMIN CONTROLLER"` |
| `PUT` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:update` | Returns `"PUT:: ADMIN CONTROLLER"` |
| `DELETE` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:delete` | Returns `"DELETE:: ADMIN CONTROLLER"` |
| `GET` | `/api/v1/client` | `ROLE_CLIENT` + `client:read` | Returns `"GET:: CLIENT CONTROLLER"` |
| `POST` | `/api/v1/client` | `ROLE_CLIENT` + `client:create` | Returns `"POST:: CLIENT CONTROLLER"` |
| `PUT` | `/api/v1/client` | `ROLE_CLIENT` + `client:update` | Returns `"PUT:: CLIENT CONTROLLER"` |
| `DELETE` | `/api/v1/client` | `ROLE_CLIENT` + `client:delete` | Returns `"DELETE:: CLIENT CONTROLLER"` |

---

## 3. Existing Authentication Flow

1. User submits username/password to `POST /api/v1/auth/login`.
2. `AuthenticationManager` authenticates via `DaoAuthenticationProvider` + `BCryptPasswordEncoder`.
3. `AuthenticationService` revokes existing tokens for the user, generates a JWT access token (24h TTL) and JWT refresh token (7d TTL) using JJWT `0.12.3` with HS256 and a Base64-decoded secret from `application.yml`.
4. Both raw access and refresh tokens are saved in the `token` table with `TokenType.BEARER`, `expired = false`, `revoked = false`.
5. Frontend stores `access_token`, `username`, and `role` in `localStorage`. It discards `refresh_token` and never refreshes.
6. `AuthInterceptor` attaches `Authorization: Bearer <token>` and calls `TokenExpiredServiceService.checkTokenExpiration()` on **every** HTTP request (including login/register), causing unauthenticated requests to trigger logout + redirect loops.
7. Backend `JwtAuthentificationFilter` extracts the JWT, calls `jwtService.extractUsername(jwt)` *outside* the `try` block, looks up the raw JWT in PostgreSQL, verifies signature/expiry, and populates `SecurityContextHolder`.
8. Logout in the frontend only deletes `token` and `username` from `localStorage` (leaves `role`, never calls backend `/auth/logout`).

---

## 4. Existing Authorization Model

Three roles defined in `com.security.jwt.models.auth.Role`:
- **`USER`**: No granular permissions; authority `ROLE_USER`.
- **`CLIENT`**: `client:read`, `client:create`, `client:update`, `client:delete`, `ROLE_CLIENT`.
- **`ADMIN`**: All `admin:*` and `client:*` permissions plus `ROLE_ADMIN`.

Note: `ClientController` has class-level `@PreAuthorize("hasRole('CLIENT')")`, which restricts `/client` endpoints to `CLIENT` role (even though `ADMIN` has `client:*` permissions). This behavior will be preserved and explicitly tested.

---

## 5. Existing Dependency Versions

### Backend (`spring-security-jwt/pom.xml`)
- Java target: `21`
- Spring Boot parent: `3.5.10` (EOL / superseded by Boot 4.x)
- `io.jsonwebtoken:jjwt-api`, `jjwt-impl`, `jjwt-jackson`: `0.12.3` (**vulnerable to CVE-2026-142242**)
- `org.postgresql:postgresql`: managed by Boot 3.5.10
- `org.projectlombok:lombok`: managed by Boot 3.5.10
- Maven Wrapper: Maven `3.9.2`, wrapper `3.2.0`

### Frontend (`angular/package.json`)
- `@angular/*`: `15.2.0` / `15.2.10` (EOL)
- `@angular/material`, `@angular/cdk`: `15.2.9` (EOL)
- `@angular/cli`, `@angular-devkit/build-angular`: `15.2.0` (EOL)
- `jwt-decode`: `^3.1.2`
- `rxjs`: `~7.8.0`
- `tslib`: `^2.3.0`
- `zone.js`: `~0.12.0`
- `typescript`: `~4.9.4`
- Karma `~6.4.0`, Jasmine `~4.5.0` / `~5.1.0`

---

## 6. Security Weaknesses Identified

### Critical
1. **Privilege escalation via public registration**: `RegisterRequest.role` is accepted directly from clients; anyone can register as `ADMIN`.
2. **Hard-coded secrets in version control**: `application.yml` contains hard-coded PostgreSQL password and JWT signing secret.
3. **Vulnerable JJWT `0.12.3` (CVE-2026-142242)**: Unbounded JWE decompression DoS in `DefaultJwtParser` through `0.13.0`.
4. **Refresh token bypass & lack of rotation**: `/auth/refresh-token` does not check whether the refresh token is revoked/expired in the DB, does not check token type (an access token could be used as a refresh token), does not rotate refresh tokens, does not detect reuse, and stores raw reusable tokens in DB.
5. **Broken logout URL**: `logoutUrl("/api/v1/auth/logout")` combined with `context-path: /api/v1` maps to `/api/v1/api/v1/auth/logout`. Also `LogoutService` only revokes the single presented token instead of the session/refresh family.
6. **Weak/plaintext password exposure in UI templates**: `login.component.html` and `register.component.html` render `{{ validateForm.value | json }}`, displaying typed passwords in plaintext on screen.

### High
7. **Overly permissive CORS origin with trailing slash**: `http://localhost:4200/` (mismatch with browser `Origin` header which never has trailing slash) and hard-coded in `WebConfig`. Also missing `X-XSRF-TOKEN` / `OPTIONS` support if CSRF + preflight are used.
8. **Missing CSRF protection**: `.csrf(AbstractHttpConfigurer::disable)` unconditionally disabled. Needs proper handling for cookie-authenticated endpoints (e.g., refresh/logout/session).
9. **Missing JWT claims validation**: No `iss` (issuer), `aud` (audience), `typ` header validation, or explicit algorithm enforcement.
10. **Uncaught JWT parsing exception in filter**: `jwtService.extractUsername(jwt)` runs outside the `try` block, leaking 500 stack traces on malformed/expired tokens instead of returning clean `401`.
11. **No database uniqueness constraint or migration management**: `app_user.username` has no `UNIQUE` constraint (race condition allows duplicate users); Hibernate uses `ddl-auto: update` and `generate-ddl: true`.
12. **Client-side auth state & guards**: `localStorage` holds raw access token and mutable `role` used by `RoleDirective`; `AuthInterceptor` logs users out on any unauthenticated request; `signup` route is mistakenly guarded by `UserGuard`.
13. **Duplicate `BCryptPasswordEncoder` bean & duplicate `TokenRepository` query bug**: `AuthenticationService` is annotated with both `@Configuration` and `@Service` and defines a `@Bean` `BCryptPasswordEncoder` separately from `ApplicationConfig`'s private `passwordEncoder()`. `TokenRepository.findAllValidTokensByUser` uses `or` instead of `and` (`t.expired = false or t.revoked = false`).
14. **Wrong HTTP status on invalid login**: Returns `404 NOT_FOUND` instead of `401 UNAUTHORIZED`.

### Medium
15. **No input validation**: `RegisterRequest` and `AuthenticationRequest` have no Jakarta Validation annotations (`@Valid`, `@NotBlank`, `@Size`).
16. **Unused/duplicate frontend code**: `TokenInterceptor` is empty and unused; `DestroyService` exists in both `src/core/services/destroy` and `src/shared/services/destroy` (and `core/DestroyService` omits `implements OnDestroy`); `AccessComponent` omits `'name'` from `displayedColumns`; `AppComponent` spec checks boilerplate text; `LoginComponent` / `RegisterComponent` omit `error` handling cleanly; `proxy.conf.json` is empty.
17. **External CDN dependency in `index.html`**: Loads `bootstrap-grid.min.css` over protocol-relative URL without SRI hash.
18. **Zero automated tests and no CI/CD**: Backend has no test methods; Angular specs fail due to missing providers; no GitHub Actions or Dependabot.
19. **Non-standard `CustomExceptonHandler` typo and status mismatch**: Returns HTTP `422` with JSON `status: 400`.
20. **Long access token TTL**: Access token lives 24 hours (`86400000` ms) with no refresh flow in the UI.
21. **Outdated documentation**: Root `README.md` references `application.properties`, `Client` folder, `environment.ts` (which does not exist), and JDK 17.

---

## 7. Target Versions (Verified 2026-12-19)

- **Java**: `25` LTS (`25.0.5.1` installed locally)
- **Spring Boot**: `4.2.1` (released 2026-12-17; patches CVE-2026-59463..59466)
- **Spring Framework**: `7.1.x` (managed by Spring Boot 4.2.1)
- **Spring Security**: `7.2.x` (managed by Spring Boot 4.2.1)
- **Jackson**: `3.x` (`tools.jackson.*`, managed by Spring Boot 4.2.1)
- **PostgreSQL JDBC Driver**: managed by Spring Boot 4.2.1
- **Flyway**: `spring-boot-starter-flyway` + `flyway-database-postgresql` (managed by Spring Boot 4.2.1)
- **JWT Library**: **Remove JJWT completely**; adopt `spring-boot-starter-oauth2-resource-server` (Nimbus JOSE + JWT managed by Spring Boot) for standard `JwtEncoder` / `JwtDecoder` with strict `iss`, `aud`, `exp`, `iat`, `nbf`, `jti`, `typ`, and `HS256` validation.
- **Angular**: `21.2.x` LTS (with compatible `@angular/material`, `@angular/cdk`, TypeScript `5.9.x`, Node.js `22.18.0`).

---

## 8. Migration Risks & Mitigations

| Risk | Mitigation |
| --- | --- |
| Spring Boot 4 modular starters & Jackson 3 (`tools.jackson.*`) breaking changes | Update imports, use `spring-boot-starter-webmvc`, `spring-boot-starter-validation`, `spring-boot-starter-oauth2-resource-server`, `spring-boot-starter-flyway`, and Spring-injected `JsonMapper` / `ObjectMapper`. |
| Spring Security 7 `DaoAuthenticationProvider` constructor / `JwtTypeValidator` / CSRF APIs | Verify exact Boot 4.2.1 / Security 7.2 APIs at compile time; use `DaoAuthenticationProvider(userDetailsService)` and explicit `OAuth2TokenValidator<Jwt>`. |
| Existing DB schema compatibility (`app_user`, `token` tables) | Write non-destructive Flyway `V1__baseline_schema.sql` using `CREATE TABLE IF NOT EXISTS`, `baseline-on-migrate: true`, and additive `V2__hardening_tokens_and_constraints.sql` adding hashed refresh token metadata, uniqueness constraint, and indexes without dropping existing data. |
| Java 25 + Lombok compatibility | Let Spring Boot 4.2.1 manage Lombok version; verify annotation processing in Maven. |
| Angular 15 → 21 major jump (6 majors) | Upgrade cleanly via official Angular 21 dependencies, migrating control flow/imports/animations/application builder (`@angular/build:application`), Material MDC/M2/M3 compatibility, and strict TypeScript 5.9. |
| Removing hard-coded secrets breaking local startup | Move original values to gitignored `spring-security-jwt-angular.env`, use environment variable placeholders in `application.yml`, and provide `.env.example` with dummy placeholder values. |
| HttpOnly cookie + CSRF cross-origin behavior (`localhost:4200` ↔ `localhost:8080`) | Configure strict CORS origins (`allowCredentials: true`, `X-XSRF-TOKEN` allowed header), SameSite `Lax` (dev) / configurable (`Strict`/`Lax`/`None`), `Secure` flag configurable for production HTTPS, and cookie-to-header CSRF repository (`CookieCsrfTokenRepository.withHttpOnlyFalse()`) for state-changing cookie-authenticated endpoints. Also provide Angular `proxy.conf.json` for same-origin local dev. |

---

## 9. Proposed Changes

### Backend
1. Upgrade `spring-boot-starter-parent` to `4.2.1`, Java to `25`, remove JJWT, add Spring Boot managed starters for validation, OAuth2 resource server, Flyway (+ PostgreSQL), and Testcontainers/H2-or-Postgres testing.
2. Externalize secrets to env vars in `application.yml` (with `dev` and `prod` profiles); store original values in gitignored `spring-security-jwt-angular.env`; create `.env.example`.
3. Add Flyway migrations preserving `app_user` and `token` tables while adding `UNIQUE(username)`, SHA-256 hashed refresh token storage, `token_family_id`, `expires_at`, `replaced_by_id`, and `revoked_at`.
4. Replace `JwtService` / `JwtAuthentificationFilter` with Nimbus-backed `JwtEncoder` + `JwtDecoder` and Spring Security OAuth2 Resource Server JWT validation + DB revocation check (via `jti` / hashed token).
5. Enforce `Role.USER` on public `/auth/register`, reject privileged role requests (`403`/`400`), add protected `POST /api/v1/admin/users` endpoint for admin provisioning, and enforce Bean Validation.
6. Implement short-lived access tokens (15m default), opaque cryptographically random rotating refresh tokens (7d default) stored as SHA-256 hashes, atomic single-use rotation, reuse detection that revokes the entire token family, HttpOnly cookie delivery (with optional `refresh_token` body fallback documented/controlled or strict cookie), and scheduled expired-token cleanup.
7. Fix logout URL to `/auth/logout` (effective `/api/v1/auth/logout`), revoke refresh token family + access token on logout, clear refresh cookie.
8. Add `/auth/me` session-restoration endpoint (plus `GET /auth/csrf` to issue CSRF cookie cleanly if needed).
9. Fix login error status to `401`, CORS origin list (configurable), CSRF protection for cookie-authenticated endpoints, security headers, and exception handling returning RFC 7807 / consistent JSON errors without leaking stack traces or secrets.

### Frontend
1. Upgrade Angular from `15.2.x` to `21.2.x` LTS, Material/CDK `21.2.x`, TypeScript `5.9.x`, modern `@angular/build:application` builder, and remove `jwt-decode` if no longer needed (session state comes from `/auth/me`).
2. Add `src/environments/environment.ts` and `environment.development.ts`, plus working `proxy.conf.json`.
3. Consolidate interceptors into a single functional `authInterceptor` (attaches in-memory access token, `withCredentials: true` for backend requests, `X-XSRF-TOKEN` for mutating cookie requests, silent single-flight refresh on `401`, never logs out on public endpoints).
4. Replace `localStorage` token/role trust with reactive in-memory `AuthService` state (Angular signals) initialized via silent refresh / `/auth/me`.
5. Update `UserGuard` / `NoAuthGuard` to functional guards awaiting session initialization; open `/signup` route to unauthenticated users; remove role selector from public registration form; remove `{{ validateForm.value | json }}` password leaks; fix `AccessComponent` columns and error handling.
6. Remove duplicate `DestroyService` and unused `TokenInterceptor`.

### Tests, CI & Docs
1. Comprehensive backend unit & integration tests (registration, duplicate, ADMIN rejection, login success/failure, JWT validation/expired/invalid/revoked, refresh success/rotation/reuse, logout, RBAC for USER/CLIENT/ADMIN, 401/403).
2. Comprehensive frontend unit tests (login, register, session init, logout, expired session/refresh, interceptor, guards, role directive, dashboard).
3. GitHub Actions CI workflows for backend (JDK 25 + Maven + vulnerability scan) and frontend (Node 22 + `npm ci` + test + build + `npm audit`), plus `.github/dependabot.yml`.
4. Updated `README.md` and final `MODERNIZATION_REPORT.md`.

---

## 10. Backwards-Compatibility Test Plan

- Existing `POST /api/v1/auth/register` with `{ username, password }` or `{ username, password, role: "USER" }` succeeds with `200` and returns `{ access_token, name, role: "USER" }` (and sets HttpOnly refresh cookie). Attempting `"ADMIN"` or `"CLIENT"` is rejected (`403 Forbidden`).
- Existing `POST /api/v1/auth/login` with valid credentials returns `200` with `{ access_token, name, role }` and sets HttpOnly refresh cookie; invalid credentials return `401`.
- Existing `POST /api/v1/auth/refresh-token` rotates refresh cookie and returns new access token; reusing an old refresh token revokes the family and returns `401`.
- Existing `POST /api/v1/auth/logout` revokes tokens and clears refresh cookie.
- Existing `GET /api/v1/users` returns `List<UserResponse>` (`id`, `username`, `role`) with no password hashes.
- Existing `/api/v1/admin` (`GET`/`POST`/`PUT`/`DELETE`) allowed only for `ADMIN`.
- Existing `/api/v1/client` (`GET`/`POST`/`PUT`/`DELETE`) allowed only for `CLIENT`.
- Existing BCrypt password hashes remain valid on login.
- Existing PostgreSQL `app_user` and `token` data preserved through Flyway baseline & additive migrations.
