# Spring Security JWT + Angular (Modernized Full-Stack Application)

A full-stack authentication and role-based authorization application built with **Java 25 LTS**, **Spring Boot 4.2.1**, **Spring Security 7.2**, **PostgreSQL** (with **Hibernate/JPA** schema management), and **Angular 21.2 LTS**.

---

## Architecture

- **Backend (`spring-security-jwt/`)**: Stateless Spring Web MVC REST API under context path `/api/v1` using Spring Security OAuth2 Resource Server (Nimbus JOSE + JWT `HS256` with strict `iss`, `aud`, `exp`, `nbf`, `typ`, `token_type`, and database `jti` revocation validation). Refresh tokens are opaque, cryptographically random, SHA-256 hashed in PostgreSQL, rotated atomically per use with reuse detection, and delivered via `HttpOnly` cookies protected by CSRF tokens.
- **Frontend (`angular/`)**: Angular 21 standalone application using Signals, functional guards (`authGuard`, `noAuthGuard`), a single functional `authInterceptor` (withCredentials, `X-XSRF-TOKEN`, single-flight silent refresh on `401`), and in-memory access tokens (no tokens or privileged roles stored in `localStorage`).

## Technology Versions

| Layer | Technology | Version |
| --- | --- | --- |
| JDK | Java LTS | `25` |
| Backend | Spring Boot | `4.2.1` |
| Web / Security | Spring Framework / Spring Security | `7.1.x` / `7.2.x` (Boot-managed) |
| JWT | Nimbus JOSE + JWT (OAuth2 Resource Server) | Boot-managed (JJWT removed due to CVE-2026-142242) |
| Database | PostgreSQL (Hibernate/JPA) | Boot-managed |
| Frontend | Angular / Angular Material / CDK | `21.2.28` / `21.2.14` |
| TypeScript | TypeScript | `5.9.3` |
| Node.js | Node.js LTS | `22.x` (`>=20.19` / `>=22.12` / `>=24.0`) |

---

## Prerequisites

- **JDK 25 LTS** (set `JAVA_HOME` to your JDK 25 directory)
- **PostgreSQL** (running locally or via Docker)
- **Node.js 22.x** and **npm 10+**
- **Chrome** (optional, for running Karma unit tests in headless mode)

---

## Environment Configuration

Hard-coded secrets have been removed from `spring-security-jwt/src/main/resources/application.yml`.

1. Copy `.env.example` to `spring-security-jwt-angular.env` (this file is gitignored and must never be committed):
   - `DB_URL` — JDBC URL (e.g. `jdbc:postgresql://localhost:5432/spring-security-jwt`)
   - `DB_USERNAME` — PostgreSQL username
   - `DB_PASSWORD` — PostgreSQL password
   - `JWT_SECRET` — Base64-encoded HMAC secret (at least 256 bits / 32 bytes; generate with `openssl rand -base64 48`)
   - `JWT_ISSUER` / `JWT_AUDIENCE` — expected JWT issuer and audience claims
   - `JWT_EXPIRATION_MS` — access token TTL (default `900000` = 15 minutes)
   - `JWT_REFRESH_EXPIRATION_MS` — refresh token TTL (default `604800000` = 7 days)
   - `CORS_ALLOWED_ORIGINS` — comma-separated exact origins without trailing slashes (e.g. `http://localhost:4200`)
   - `AUTH_COOKIE_SECURE` — `false` for local HTTP dev, `true` for production HTTPS
   - `AUTH_COOKIE_SAME_SITE` — `Lax` (dev) or `Strict` (prod)
   - `BOOTSTRAP_ADMIN_USERNAME` / `BOOTSTRAP_ADMIN_PASSWORD` — optional one-time admin bootstrap (disabled unless both are set; password must be ≥ 12 characters)

2. Create the PostgreSQL database:
   ```sql
   CREATE DATABASE "spring-security-jwt";
   ```

In the **`dev`** profile (`application-dev.yml`), Hibernate uses `ddl-auto: update` to automatically create required tables (`app_user`, `token`), sequences (`app_user_seq`, `token_seq`), constraints, and indexes against an empty local PostgreSQL database without dropping existing data on restart.

In the **`prod`** profile (`application-prod.yml`), Hibernate stays strictly at `ddl-auto: validate` (`generate-ddl: false`) and never alters schemas automatically. Before starting production against an empty PostgreSQL database, execute the schema initialization DDL below (or export it from your JPA entities):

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

### Console Logging Security

`application.yml` explicitly sets `debug: false`, `trace: false`, `spring.jpa.show-sql: false`, and safe logger levels (`org.springframework.web: WARN`, `org.springframework.security: WARN`, `org.springframework.core.env: WARN`, `org.hibernate.SQL: WARN`, `org.hibernate.orm.jdbc.bind: OFF`, `org.hibernate.orm.connections.pooling: WARN`) so ambient `DEBUG` environment variables cannot expose JDBC URLs, raw JWTs, CSRF tokens, or request payloads in console output. Sensitive DTO and entity fields (`password`, `token`, `tokenHash`, `accessToken`) are also excluded from `toString()`.

---

## Running Locally

### Backend

Load the variables from `spring-security-jwt-angular.env` into your shell, then start Spring Boot:

**PowerShell:**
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

The API listens on `http://localhost:8080/api/v1`.

### Frontend

```bash
cd angular
npm ci
npm start
```

Open `http://localhost:4200`. The dev server uses `angular/proxy.conf.json` to proxy `/api` to `http://localhost:8080`, keeping cookies same-origin in local development.

---

## API Endpoints

All routes are served under `/api/v1`.

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/auth/csrf` | Public | Issues `XSRF-TOKEN` cookie for cookie-authenticated endpoints |
| `POST` | `/api/v1/auth/register` | Public | Registers a `USER` account only (rejects `ADMIN`/`CLIENT` with `403`, duplicate with `409`); sets HttpOnly refresh cookie |
| `POST` | `/api/v1/auth/login` | Public | Authenticates user (`401` on failure), returns short-lived access JWT, sets HttpOnly refresh cookie |
| `POST` | `/api/v1/auth/refresh-token` | Refresh cookie + CSRF | Atomically rotates refresh token (reuse revokes entire family) and returns new access JWT |
| `POST` | `/api/v1/auth/logout` | Cookie/Bearer + CSRF | Revokes token family and clears refresh cookie (`204 No Content`) |
| `GET` | `/api/v1/auth/me` | Authenticated | Returns current user `{ id, username, role }` (never password hash) |
| `GET` | `/api/v1/users` | Authenticated | Returns list of users (`id`, `username`, `role`) |
| `GET/POST/PUT/DELETE` | `/api/v1/admin` | `ROLE_ADMIN` + `admin:*` | Admin resource endpoints |
| `POST` | `/api/v1/admin/users` | `ROLE_ADMIN` + `admin:create` | Protected user/admin provisioning endpoint |
| `GET/POST/PUT/DELETE` | `/api/v1/client` | `client:*` authority (`CLIENT`, `ADMIN`) | Client resource endpoints |

---

## Authentication & Authorization Flow

1. **Login / Registration**: Backend issues a 15-minute signed HS256 JWT (`access_token`) and a 7-day opaque refresh token stored as a SHA-256 hash in PostgreSQL and sent exclusively in an `HttpOnly` cookie (`Path=/api/v1/auth`).
2. **Public registration hardening**: Public `/auth/register` always assigns `USER`. Attempts to pass `role: "ADMIN"` or `role: "CLIENT"` return `403 Forbidden`.
3. **API requests**: Angular keeps `access_token` in memory and sends `Authorization: Bearer <token>`. The backend verifies signature, algorithm (`HS256`), `iss`, `aud`, `exp`/`nbf`, `typ`, `token_type`, and active `jti` status in PostgreSQL.
4. **Silent refresh & reuse detection**: On reload or `401`, Angular fetches `/auth/csrf` and posts to `/auth/refresh-token` with `withCredentials: true` and `X-XSRF-TOKEN`. Presenting an already-rotated/revoked refresh token revokes the entire token family immediately.
5. **Logout**: Calling `POST /api/v1/auth/logout` with CSRF revokes the token family and clears the refresh cookie.

### Roles

- `USER`: `ROLE_USER` (authenticated dashboard access)
- `CLIENT`: `ROLE_CLIENT` + `client:read`, `client:create`, `client:update`, `client:delete`
- `ADMIN`: `ROLE_ADMIN` + all `admin:*` and `client:*` permissions

---

## Testing & Verification

### Backend
```powershell
cd spring-security-jwt
.\mvnw.cmd clean verify
```
Runs unit and Spring Boot integration tests against H2 (PostgreSQL compatibility mode) with Hibernate `ddl-auto: update`.

To also run the real PostgreSQL integration suite (`PostgresIntegrationTest` and `PostgresFreshSchemaTest`), set the PostgreSQL test environment variables (automatically configured in Backend CI with a `postgres:17-alpine` service container):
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

## Deployment & Security Recommendations

### Cookie Settings: Same-Site vs Cross-Site Deployments

Both the `refresh_token` cookie (`HttpOnly`, `Path=/api/v1/auth`) and the `XSRF-TOKEN` cookie (`HttpOnly=false`, `Path=/`) derive `Secure` and `SameSite` from `AUTH_COOKIE_SECURE` and `AUTH_COOKIE_SAME_SITE`.

| Deployment Topology | Recommended Settings | Notes |
| --- | --- | --- |
| **Local dev (Angular proxy `http://localhost:4200/api`)** | `SPRING_PROFILES_ACTIVE=dev`, `AUTH_COOKIE_SECURE=false`, `AUTH_COOKIE_SAME_SITE=Lax` | Same-origin via `proxy.conf.json`; `document.cookie` can read `XSRF-TOKEN`. |
| **Production same-origin (reverse proxy serving SPA + `/api/v1`) — Recommended** | `SPRING_PROFILES_ACTIVE=prod`, `AUTH_COOKIE_SECURE=true`, `AUTH_COOKIE_SAME_SITE=Strict` | Best security posture. Browser stores/sends both cookies over HTTPS, and Angular reads `XSRF-TOKEN` from `document.cookie`. |
| **Production same-site subdomains (`app.example.com` + `api.example.com`)** | `AUTH_COOKIE_SECURE=true`, `AUTH_COOKIE_SAME_SITE=Lax` or `Strict`, exact `CORS_ALLOWED_ORIGINS=https://app.example.com` | **CSRF caveat**: `document.cookie` on `app.example.com` cannot read a host-only `XSRF-TOKEN` cookie set by `api.example.com`; either proxy `/api` under `app.example.com` (recommended) or update the frontend to cache the `token` field returned by `GET /api/v1/auth/csrf` in memory and send it in `X-XSRF-TOKEN`. |
| **Production cross-site (different eTLD+1, e.g., `app.foo.com` + `api.bar.com`)** | `AUTH_COOKIE_SECURE=true`, `AUTH_COOKIE_SAME_SITE=None`, exact `CORS_ALLOWED_ORIGINS=https://app.foo.com` | Browsers increasingly block third-party cookies; `document.cookie` cannot read `XSRF-TOKEN` across sites. Prefer a same-origin BFF/reverse proxy instead of cross-site cookies. |

### General Hardening
- Always run with `SPRING_PROFILES_ACTIVE=prod`, HTTPS enabled, `AUTH_COOKIE_SECURE=true`, and `AUTH_COOKIE_SAME_SITE=Strict`.
- Rotate `JWT_SECRET` using a cryptographically random 256-bit (or larger) Base64 key stored in a secret manager. Any credentials or JWT secret previously committed to public Git history must be treated as compromised and rotated immediately.
- Never commit `spring-security-jwt-angular.env` or any real credentials.
- Configure exact production origins in `CORS_ALLOWED_ORIGINS` (no wildcards, no trailing slashes).
- Keep automated Dependabot PRs and CI vulnerability scans enabled.
- Apply rate limiting and account lockout controls at the API gateway/reverse proxy for `/auth/login` and `/auth/register`.
