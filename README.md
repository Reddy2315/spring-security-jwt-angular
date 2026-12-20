# Spring Security JWT + Angular

A full-stack authentication, session-management, and role-based authorization application built with **Java 25 LTS**, **Spring Boot 4.2.1**, **Spring Security 7.2**, **PostgreSQL** (with **Hibernate/JPA** schema management), and **Angular 21.2**.

Both the access JWT and opaque refresh token are stored strictly in **`HttpOnly` cookies** — neither token is returned in JSON response bodies, exposed to Angular JavaScript, or stored in `localStorage` / `sessionStorage`.

---

## Documentation Map

- **Root overview** (this file) — architecture, quickstart, API summary, CI, and security trade-offs
- **Backend guide:** [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md) — Spring Security filter chain, Nimbus JWT, cookies, CSRF, JPA schema & production DDL, Postman/curl examples, PostgreSQL tests, and credential rotation runbook
- **Frontend guide:** [angular/README.md](angular/README.md) — Angular 21 standalone bootstrap, guards, functional interceptor, signals, Web Locks cross-tab refresh coordination, proxy config, and tests
- **Architecture deep dive:** [SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md](SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md) — sequence diagrams, cookie/CSRF rationale, security boundaries, credential rotation runbook, and trade-offs
- **Modernization history:** [MODERNIZATION_AUDIT.md](MODERNIZATION_AUDIT.md) (baseline pre-upgrade audit) and [MODERNIZATION_REPORT.md](MODERNIZATION_REPORT.md) (completed upgrade and hardening record)

---

## Architecture Overview

```mermaid
flowchart LR
    U[User] --> B[Browser]
    subgraph Client["Angular 21 SPA"]
        UI["Standalone Components & Guards"]
        AS["AuthService (Signals + Web Locks)"]
        INT["authInterceptor (withCredentials + X-XSRF-TOKEN)"]
        UI --> AS
        UI --> INT
        AS --> INT
    end
    B --- Client
    INT -->|"HTTP dev proxy / HTTPS prod<br/>withCredentials: true"| API["Spring Boot 4.2.1 REST API (/api/v1)"]

    subgraph Security["Spring Security 7.2 Filter Chain"]
        CSRF["CSRF Validation (XSRF-TOKEN / X-XSRF-TOKEN)"]
        RES["Cookie-Only BearerTokenResolver"]
        JWT["Nimbus HS256 JwtDecoder (stateless)"]
        AUTHZ["URL Roles + @PreAuthorize Permissions"]
        CSRF --> RES --> JWT --> AUTHZ
    end

    API --> Security
    AUTHZ --> SVC["Auth, User & Admin Services"]
    SVC --> DB[("PostgreSQL<br/>app_user + hashed refresh tokens")]
    SVC --> COOKIES["HttpOnly Set-Cookie Headers"]
    COOKIES --> B
```

### Core Architectural Decisions

- **Stateless access authentication:** Short-lived **5-minute** HS256 JWT stored only in an `HttpOnly` cookie (`access_token`, `Path=/api/v1`). Validated locally via Spring Security OAuth2 Resource Server + Nimbus JOSE + JWT with **no database lookup** on authenticated API requests.
- **No `Authorization: Bearer` fallback:** The custom `BearerTokenResolver` reads only the `access_token` cookie; `Authorization: Bearer` headers and `refresh_token` cookies are ignored as access credentials.
- **Stateful refresh-token lifecycle:** Cryptographically random opaque token (48 random bytes, URL-safe Base64) stored strictly as a **SHA-256 hex digest** in PostgreSQL (`token` table), delivered via an `HttpOnly` cookie (`refresh_token`, `Path=/api/v1/auth`, **7-day** lifetime). Rotated atomically with `PESSIMISTIC_WRITE` locking and family-wide **reuse detection**.
- **CSRF protection on every unsafe method:** Spring Security enforces `CookieCsrfTokenRepository.withHttpOnlyFalse()` (`XSRF-TOKEN`, `Path=/`) and `X-XSRF-TOKEN` via `SpaCsrfTokenRequestHandler` on `POST`, `PUT`, `PATCH`, and `DELETE` — including login, registration, refresh, logout, and admin mutations.
- **Cross-tab refresh coordination:** Angular coordinates session restoration and `401`-triggered refresh across browser tabs using the Web Locks API (`spring-security-jwt:auth-refresh`) and probes `GET /api/v1/auth/me` inside the lock so sibling tabs reuse newly refreshed cookies instead of triggering reuse detection.
- **No tokens in JSON or browser storage:** Login, registration, and refresh return metadata only (`{ name, role, expires_in }`). Angular stores only non-sensitive user metadata (`id`, `username`, `role`) in signals.
- **No Spring Session, no BFF, no Flyway:** `SessionCreationPolicy.STATELESS` with Hibernate `ddl-auto: update` in `dev`/`test` and `ddl-auto: validate` in `prod`.

---

## Technology Stack

Versions reflect `spring-security-jwt/pom.xml` and `angular/package.json`.

| Layer | Technology | Version |
| --- | --- | --- |
| JDK | Java LTS | `25` |
| Backend | Spring Boot (`spring-boot-starter-parent`) | `4.2.1` |
| Web / Security | Spring Framework / Spring Security | Boot-managed (`7.1.x` / `7.2.x`) |
| JWT | Nimbus JOSE + JWT (`spring-boot-starter-oauth2-resource-server`) | Boot-managed (JJWT removed) |
| Database | PostgreSQL (`org.postgresql:postgresql` + Hibernate/JPA) | Boot-managed |
| Build Tool (Backend) | Maven Wrapper (`mvnw` / `mvnw.cmd`) | Included |
| Frontend | Angular / Angular Material / Angular CDK | `^21.2.28` / `^21.2.14` |
| RxJS / Zone.js / tslib | `rxjs` / `zone.js` / `tslib` | `~7.8.0` / `~0.16.0` / `^2.8.1` |
| Build Tool (Frontend) | `@angular/build` / `@angular/cli` | `^21.2.34` |
| TypeScript | `typescript` | `~5.9.3` |
| Frontend Tests | Karma / Jasmine / ChromeHeadless | `~6.4.4` / `~5.6.0` |
| Node.js (CI) | Node.js LTS | `22` |

---

## Repository Structure

```text
spring-security-jwt-angular/
├── .env.example                            # Safe placeholder environment variables
├── .github/
│   ├── dependabot.yml                      # Dependency update automation
│   └── workflows/
│       ├── backend-ci.yml                  # JDK 25 + PostgreSQL 17 + Maven verify + Trivy
│       └── frontend-ci.yml                 # Node 22 + npm ci + Karma tests + build + npm audit
├── README.md                               # Project entry point (this file)
├── SPRING_SECURITY_JWT_COOKIE_ARCHITECTURE.md
├── MODERNIZATION_AUDIT.md                  # Historical pre-upgrade audit
├── MODERNIZATION_REPORT.md                 # Upgrade & hardening summary
├── spring-security-jwt/                    # Spring Boot REST API
│   ├── Readme.md                           # Detailed backend guide & DDL
│   ├── pom.xml
│   ├── mvnw / mvnw.cmd
│   └── src/
│       ├── main/java/com/security/jwt/     # config, controllers, dto, exception, models, repository, services
│       ├── main/resources/                 # application.yml, application-dev.yml, application-prod.yml
│       └── test/                           # Unit, H2 MockMvc, and PostgreSQL integration tests
└── angular/                                # Angular 21 standalone SPA
    ├── README.md                           # Detailed frontend guide
    ├── package.json
    ├── angular.json
    ├── proxy.conf.json                     # Proxies /api -> http://localhost:8080
    └── src/
        ├── app/                            # Root AppComponent
        ├── core/                           # guards, http context, interceptors, models, services
        ├── environments/                   # environment.ts, environment.development.ts
        ├── features/                       # login, register, dashboard, profile, admin-dashboard, admin-users
        ├── shared/                         # navbar, role directive
        └── main.ts                         # Standalone bootstrap & route definitions
```

---

## Authentication Flow Summary

1. **CSRF initialization:** Angular calls `GET /api/v1/auth/csrf` (`withCredentials: true`). The backend responds `204 No Content` and sets the JavaScript-readable `XSRF-TOKEN` cookie (`Path=/`).
2. **Login / Registration:** Angular submits credentials with `X-XSRF-TOKEN` to `POST /api/v1/auth/login` or `POST /api/v1/auth/register`. Public registration accepts only `USER` (rejecting `ADMIN` / `CLIENT` with `403`). The backend sets `access_token` (`HttpOnly`, `Path=/api/v1`, 5 min) and `refresh_token` (`HttpOnly`, `Path=/api/v1/auth`, 7 days), persists only the SHA-256 hash of the refresh token in PostgreSQL, and returns `{ name, role, expires_in }`.
3. **Authenticated requests:** Angular sends requests with `withCredentials: true` (and `X-XSRF-TOKEN` on mutating methods). The browser attaches `access_token` automatically. Spring Security validates HS256 signature, `typ=JWT`, `iss`, `aud`, `exp`/`nbf` (30-second clock-skew tolerance), and `token_type=ACCESS` locally without querying PostgreSQL.
4. **Cross-tab refresh on expiry (`401`):** `authInterceptor` invokes `AuthService.refreshAccessToken()`, which acquires the exclusive Web Lock `spring-security-jwt:auth-refresh`, probes `GET /api/v1/auth/me` inside the lock, and refreshes via `POST /api/v1/auth/refresh-token` only if the probe returns `401`. Sibling tabs waiting for the lock probe `/auth/me`, receive `200`, and reuse the newly shared access cookie without rotating again.
5. **Reuse detection:** If an already-rotated or revoked refresh token is presented directly, PostgreSQL row locking serializes competing requests and revokes the entire refresh-token family, clearing both auth cookies and returning `401`.
6. **Logout:** Angular fetches the CSRF cookie and sends `POST /api/v1/auth/logout` with `X-XSRF-TOKEN`. The backend revokes the refresh-token family, clears both cookies (`Max-Age=0`), and returns `204 No Content`. Angular clears local metadata only after server success.

### Cookie Summary

| Cookie | HttpOnly | Path | Lifetime | Dev (`dev` profile) | Prod (`prod` profile) |
| --- | --- | --- | --- | --- | --- |
| `access_token` | Yes | `/api/v1` | 5 minutes (`300s`) | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |
| `refresh_token` | Yes | `/api/v1/auth` | 7 days (`604800s`) | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |
| `XSRF-TOKEN` | No | `/` | Spring-managed | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |

`HttpOnly` prevents JavaScript access through `document.cookie`; cookies remain visible to the browser owner in developer tools.

---

## Role-Based Access Control (RBAC)

Authorization combines URL-level role rules in `SecurityConfiguration` with method-level `@PreAuthorize` permission checks in controllers.

| Role | Granted Authorities |
| --- | --- |
| `USER` | `ROLE_USER` |
| `CLIENT` | `ROLE_CLIENT`, `client:read`, `client:create`, `client:update`, `client:delete` |
| `ADMIN` | `ROLE_ADMIN`, `admin:read`, `admin:create`, `admin:update`, `admin:delete`, `client:read`, `client:create`, `client:update`, `client:delete` |

### Admin Functionality

The Angular SPA provides lazy-loaded `/admin` (dashboard metrics) and `/admin/users` (paginated search, role filter, user creation, role updates, and deletion) backed by `/api/v1/admin/**`. Self-demotion and self-deletion are rejected by the backend (`400 Bad Request`). Changing a user's role revokes all active refresh tokens for that user; deleting a user deletes their refresh-token rows.

---

## Main API Endpoints

All routes are served under `/api/v1`. Every `POST`, `PUT`, `PATCH`, and `DELETE` request requires the `X-XSRF-TOKEN` header matching the `XSRF-TOKEN` cookie.

| Method | Path | Authorization | Notes |
| --- | --- | --- | --- |
| `GET` | `/api/v1/auth/csrf` | Public | Issues `XSRF-TOKEN` cookie (`204 No Content`, `Cache-Control: no-store`) |
| `POST` | `/api/v1/auth/register` | Public + CSRF | Registers `USER` only (`403` for `ADMIN`/`CLIENT`, `409` duplicate, `400` invalid); sets auth cookies |
| `POST` | `/api/v1/auth/login` | Public + CSRF | Authenticates user (`401` on invalid credentials); sets auth cookies; returns metadata only |
| `POST` | `/api/v1/auth/refresh-token` | Refresh cookie + CSRF | Rotates refresh token and access cookie; detects reuse and revokes family |
| `POST` | `/api/v1/auth/logout` | Refresh cookie + CSRF | Revokes refresh-token family and clears auth cookies (`204 No Content`) |
| `GET` | `/api/v1/auth/me` | Authenticated | Returns `{ id, username, role }` (never password hash) |
| `GET` | `/api/v1/users` | `ROLE_ADMIN` + `admin:read` | Returns list of all users (`{ id, username, role }`) |
| `GET` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:read` | Admin health/demo endpoint |
| `POST` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:create` | Admin demo endpoint |
| `PUT` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:update` | Admin demo endpoint |
| `DELETE` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:delete` | Admin demo endpoint |
| `GET` | `/api/v1/admin/dashboard/summary` | `ROLE_ADMIN` + `admin:read` | Returns `{ totalUsers, roleCounts }` |
| `GET` | `/api/v1/admin/users` | `ROLE_ADMIN` + `admin:read` | Paginated user listing (`search`, `role`, `page`, `size`) |
| `GET` | `/api/v1/admin/users/{id}` | `ROLE_ADMIN` + `admin:read` | Fetches single user by ID |
| `POST` | `/api/v1/admin/users` | `ROLE_ADMIN` + `admin:create` | Creates user with explicit role (`201 Created`) |
| `PUT` | `/api/v1/admin/users/{id}/role` | `ROLE_ADMIN` + `admin:update` | Updates role and revokes target's refresh tokens (blocks self-demotion) |
| `DELETE` | `/api/v1/admin/users/{id}` | `ROLE_ADMIN` + `admin:delete` | Deletes user and their token rows (`204 No Content`, blocks self-deletion) |
| `GET/POST/PUT/DELETE` | `/api/v1/client` | `ROLE_CLIENT` or `ROLE_ADMIN` + `client:*` | Client resource endpoints |

---

## Prerequisites

- **JDK 25 LTS** (set `JAVA_HOME` to your JDK 25 directory)
- **PostgreSQL** (local service or container; CI tests against PostgreSQL 17)
- **Node.js 22.x** and **npm 10+**
- **Chrome** (for headless Karma unit tests)

---

## Environment Configuration

Hard-coded credentials have been removed from `application.yml`. Copy `.env.example` to a gitignored file such as `spring-security-jwt-angular.env` (never commit real secrets) and set:

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `SPRING_PROFILES_ACTIVE` | No | `dev` | Active profile (`dev` or `prod`) |
| `SERVER_PORT` | No | `8080` | Backend HTTP port |
| `DB_URL` | Yes | — | PostgreSQL JDBC URL (e.g. `jdbc:postgresql://localhost:5432/spring-security-jwt`) |
| `DB_USERNAME` | Yes | — | PostgreSQL username |
| `DB_PASSWORD` | Yes | — | PostgreSQL password |
| `JWT_SECRET` | Yes | — | Base64-encoded HS256 secret (≥ 32 decoded bytes; recommend `openssl rand -base64 48`) |
| `JWT_ISSUER` | No | `spring-security-jwt` | Expected `iss` claim |
| `JWT_AUDIENCE` | No | `spring-security-jwt-angular` | Expected `aud` claim |
| `JWT_EXPIRATION_MS` | No | `300000` | Access JWT lifetime (5 minutes) |
| `JWT_REFRESH_EXPIRATION_MS` | No | `604800000` | Refresh token lifetime (7 days) |
| `CORS_ALLOWED_ORIGINS` | Prod: Yes | `http://localhost:4200` (dev) | Comma-separated exact origins without trailing slashes |
| `AUTH_COOKIE_SECURE` | No | `false` (`dev`) / `true` (`prod`) | Startup fails in `prod` if `false` |
| `AUTH_COOKIE_SAME_SITE` | No | `Lax` (`dev`) / `Strict` (`prod`) | Cookie `SameSite` policy |
| `AUTH_ACCESS_COOKIE_PATH` | No | `/api/v1` | `access_token` cookie path |
| `AUTH_COOKIE_PATH` | No | `/api/v1/auth` | `refresh_token` cookie path |
| `TOKEN_CLEANUP_CRON` | No | `0 0 * * * *` | Scheduled purge cron for expired/old revoked refresh tokens |
| `TOKEN_CLEANUP_RETENTION_DAYS` | No | `7` | Retention window before expired/revoked refresh rows are purged |
| `BOOTSTRAP_ADMIN_USERNAME` | No | empty | Optional one-time admin bootstrap (disabled unless both vars are set) |
| `BOOTSTRAP_ADMIN_PASSWORD` | No | empty | Must be ≥ 12 characters when bootstrap is enabled |

Create the database before starting the backend:

```sql
CREATE DATABASE "spring-security-jwt";
```

In `dev`, Hibernate (`ddl-auto: update`) manages schema creation/updates automatically. In `prod`, Hibernate uses `ddl-auto: validate` — execute the DDL in [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md#production-database-initialization) against an empty database before starting the application.

---

## Running Locally

### Backend

**Windows PowerShell:**

```powershell
Get-Content .\spring-security-jwt-angular.env | ForEach-Object {
  if ($_ -match '^([^#=]+)=(.*)$') { [Environment]::SetEnvironmentVariable($matches[1].Trim(), $matches[2].Trim()) }
}
cd spring-security-jwt
.\mvnw.cmd spring-boot:run
```

**macOS / Linux:**

```bash
set -a && source spring-security-jwt-angular.env && set +a
cd spring-security-jwt
./mvnw spring-boot:run
```

API base URL: `http://localhost:8080/api/v1`

### Frontend

```bash
cd angular
npm ci
npm start
```

Open `http://localhost:4200`. `npm start` runs `ng serve --proxy-config proxy.conf.json`, forwarding `/api` to `http://localhost:8080` so cookies stay same-origin during development.

---

## Testing & Verification

### Backend

```powershell
cd spring-security-jwt
.\mvnw.cmd clean verify
```

Runs unit tests and Spring Boot `MockMvc` integration tests against H2 (`MODE=PostgreSQL`).

To include `PostgresIntegrationTest` (including `concurrentRefreshTokenRotationAllowsOnlyOneWinnerAndRevokesFamily`) and `PostgresFreshSchemaTest`, set:

```powershell
$env:POSTGRES_TEST_JDBC_URL = "jdbc:postgresql://localhost:5432/security_jwt_test"
$env:POSTGRES_TEST_USERNAME = "ci_test"
$env:POSTGRES_TEST_PASSWORD = "<password>"
.\mvnw.cmd clean verify
```

### Frontend

```bash
cd angular
npm ci
npm test -- --watch=false --browsers=ChromeHeadless
npm run build
```

---

## CI Workflows

- **Backend CI** (`.github/workflows/backend-ci.yml`): Runs on pushes/PRs touching `spring-security-jwt/**` or the workflow file. Uses JDK 25, starts a `postgres:17-alpine` service container, runs `./mvnw -B clean verify` (including PostgreSQL integration and fresh-schema tests), and runs a Trivy filesystem scan (`CRITICAL,HIGH`, `ignore-unfixed: true`, `exit-code: 1`).
- **Frontend CI** (`.github/workflows/frontend-ci.yml`): Runs on pushes/PRs touching `angular/**` or the workflow file. Uses Node.js 22, runs `npm ci`, Karma headless tests, `npm run build`, `npm audit --omit=dev --audit-level=high`, and an informational full `npm audit`.
- **Dependabot** (`.github/dependabot.yml`): Automated dependency update PRs.

---

## Security Considerations & Known Trade-Offs

- **Stateless access-JWT revocation window:** Already-issued access JWTs are validated locally without a database lookup. Logout, role changes, and user deletion revoke/remove refresh tokens immediately, but an already-issued access JWT remains valid until expiration (default 5 minutes, plus a **30-second clock-skew tolerance** in `JwtTimestampValidator`).
- **Cross-tab refresh requirement:** Multi-tab coordination relies on the browser Web Locks API (`navigator.locks`), available in modern browsers over HTTPS or `http://localhost`. If unavailable, Angular fails safely rather than permitting uncoordinated concurrent refreshes.
- **Same-origin production topology:** Production enforces `AUTH_COOKIE_SECURE=true` and defaults to `SameSite=Strict`. Serve the Angular SPA and `/api/v1` from the same origin via a reverse proxy unless you deliberately redesign CORS, cookie `SameSite`, and CSRF handling.
- **XSS is still dangerous:** `HttpOnly` blocks `document.cookie` extraction, not forged same-origin requests from injected JavaScript. Maintain strict output encoding, CSP, and dependency hygiene.
- **Public Git history secret exposure:** Historical JWT signing keys and database credentials committed in earlier repository history must be treated as compromised and rotated. See the full [Credential Rotation Runbook](spring-security-jwt/Readme.md#credential-rotation-runbook) in the backend guide.
