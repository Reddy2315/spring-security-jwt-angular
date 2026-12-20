# Spring Security JWT Authentication — Cookie-Based Architecture

> **Project:** Spring Boot REST API + Angular SPA  
> **Branch:** `modernization/phase-1-platform-upgrade`  
> **Architecture:** Stateless JWT access authentication in an HttpOnly cookie, opaque rotating refresh token, CSRF protection, and Web Locks cross-tab refresh coordination.  
> **Status:** Reconciled against the current source code and tests on `modernization/phase-1-platform-upgrade`. Re-run the test suites after any security-sensitive change.

## 1. What we built

The application uses **JWT for short-lived access authentication** without exposing the access token to Angular JavaScript. The backend sends the JWT in an `HttpOnly` cookie. The browser stores the cookie and automatically attaches it to matching API requests.

A separate **opaque refresh token** is used to obtain a new access JWT after the five-minute access token expires. Refresh tokens are stored server-side only as SHA-256 hashes and are rotated when used.

Because browsers automatically attach cookies, the application also uses **CSRF protection**. Angular reads the intentionally JavaScript-readable `XSRF-TOKEN` cookie and sends its value in the `X-XSRF-TOKEN` request header for state-changing requests.

The access-token validation path is stateless: Spring Security validates the JWT signature and claims locally. It does **not** query the database for the access token or its `jti` on every API request. Refresh-token lifecycle operations remain stateful because refresh-token rotation and reuse detection require server-side records.

### Main design decisions

| Concern | Decision | Reason |
|---|---|---|
| Access authentication | Signed JWT in `access_token` HttpOnly cookie | JavaScript cannot read the access token through `document.cookie`; the browser sends it automatically. |
| Access-token lifetime | 5 minutes (`300s`) + 30-second clock-skew tolerance | Limits replay window; `JwtTimestampValidator(Duration.ofSeconds(30))` tolerates up to 30s clock skew. |
| Refresh credential generation | 48 random bytes (`SecureRandom`), URL-safe Base64 without padding | High-entropy opaque token not exposed to Angular JavaScript. |
| Refresh persistence | Store only a SHA-256 hash, not the raw refresh token | A database read does not reveal a directly reusable refresh credential. |
| Refresh lifecycle | Rotate on use; track token family; detect reuse | Limits refresh-token replay and supports family revocation. |
| Access validation | Spring Security Resource Server + Nimbus JWT decoder | Validates signature and claims locally, without a database lookup per request. |
| Browser request protection | CSRF cookie + matching request header | Protects cookie-authenticated state-changing endpoints from cross-site request forgery. |
| Authorization | Roles/authorities enforced by Spring Security and backend rules | Hiding an Angular menu is not an authorization boundary. |
| Server session | No Spring Session; `SessionCreationPolicy.STATELESS` | The application does not use a server-side HTTP session for access authentication. |
| Backend-for-Frontend | Not used | Angular calls the Spring Boot API directly. |

**Important distinction:** The access-token validation path is stateless, but the complete authentication system is not entirely stateless. Refresh-token rotation, reuse detection, and family revocation use database state.

---

## 2. High-level architecture

```mermaid
flowchart LR
    U[User] --> B[Browser]
    subgraph Client["Angular SPA"]
        UI["Components and routes"]
        AS["Auth service (Signals + Web Locks)"]
        HTTP["HTTP interceptor"]
        UI --> AS
        UI --> HTTP
        AS --> HTTP
    end
    B --- Client
    HTTP -->|"HTTPS or local HTTP, withCredentials"| API["Spring Boot REST API"]

    subgraph Security["Spring Security filter chain"]
        CSRF["CSRF validation"]
        RES["Cookie-only Bearer token resolver"]
        JWT["JWT decoder and claim validators"]
        AUTHZ["Role and authority authorization"]
        CSRF --> RES --> JWT --> AUTHZ
    end
    API --> Security
    AUTHZ --> SVC["Authentication and business services"]
    SVC --> DB[(PostgreSQL)]
    SVC --> COOKIES["Set-Cookie response headers"]
    COOKIES --> B

    DB --- RT[("Refresh-token records only")]
```

### Component responsibilities

- **Angular SPA:** Renders pages and calls the API. It does not keep an access token in `localStorage`, `sessionStorage`, an Angular access-token signal, or an `Authorization: Bearer` header.
- **Angular HTTP interceptor:** Sends requests with credentials, adds the `X-XSRF-TOKEN` header for unsafe methods, and handles one refresh-and-retry path after an eligible `401` response.
- **Browser cookie jar:** Stores cookies and attaches them according to host, path, `Secure`, and `SameSite` rules.
- **Cookie-only Bearer token resolver:** Extracts the access JWT from the `access_token` cookie. The backend deliberately does not accept an `Authorization: Bearer ...` header as an alternative access-token transport.
- **JWT decoder:** Verifies the signature and validates the configured claims and token type.
- **Spring Security authorization:** Enforces authentication and role/authority rules on backend endpoints.
- **Authentication services:** Authenticate credentials, create tokens, rotate refresh tokens, revoke refresh families, and set/clear cookies.
- **PostgreSQL:** Persists refresh-token hashes and their lifecycle/family information. Access JWTs are not looked up in the database for normal API authentication.

---

## 3. Cookie design

The implementation uses three cookies with different purposes.

| Cookie | Purpose | HttpOnly | Path | Lifetime | Local development | Production |
|---|---|---:|---|---:|---|---|
| `access_token` | Short-lived JWT used for API authentication | Yes | `/api/v1` | 300 seconds | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |
| `refresh_token` | Opaque credential used to refresh the access JWT | Yes | `/api/v1/auth` | 604,800 seconds (7 days) | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |
| `XSRF-TOKEN` | CSRF token copied into the request header | No | `/` | Managed by the CSRF implementation | `Secure=false`, `SameSite=Lax` | `Secure=true`, `SameSite=Strict` |

Additional cookie choices:

- No `Domain` attribute is set, so cookies are host-only.
- The access cookie is sent to `/api/v1/...` endpoints. The refresh cookie is sent only to `/api/v1/auth/...` endpoints.
- The CSRF cookie is intentionally readable by Angular JavaScript. That is required so the frontend can copy its value into the `X-XSRF-TOKEN` header.
- The access and refresh cookies are `HttpOnly`. JavaScript cannot read their values using `document.cookie`.
- `HttpOnly` does **not** hide cookies from the browser owner. They remain visible in browser developer tools, including the Application/Storage and Network panels. This is expected.

### Local and production behavior

- **Local development:** HTTP is supported, so the development cookie profile uses `Secure=false` and `SameSite=Lax`.
- **Production:** HTTPS is required. The production cookie profile uses `Secure=true`; startup validation rejects a production configuration that attempts to disable secure cookies. The reported production profile uses `SameSite=Strict`.
- The production setup assumes Angular and the API are exposed through a **same-origin deployment/reverse proxy**. A truly cross-site frontend/API deployment needs a deliberate redesign of cookie `SameSite`, CORS, and CSRF configuration. Do not simply change one cookie flag and assume the deployment is secure.

---

## 4. Login flow — credentials to cookies

Before login, the browser obtains a CSRF token. Login is a state-changing `POST`, so it must include the CSRF header even though the user is not authenticated yet.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser
    participant Angular as Angular SPA
    participant API as Spring Boot API
    participant Sec as Spring Security
    participant Auth as AuthenticationService
    participant DB as PostgreSQL

    User->>Angular: Open login page
    Angular->>API: GET /api/v1/auth/csrf
    API-->>Browser: 204 No Content, Set-Cookie XSRF-TOKEN
    User->>Angular: Submit username and password
    Angular->>API: POST /api/v1/auth/login (credentials + X-XSRF-TOKEN)
    API->>Sec: Run CSRF and security filters
    Sec->>Auth: Permit public login after CSRF validation
    Auth->>Auth: Authenticate supplied credentials
    Auth->>Auth: Create signed 5-minute access JWT
    Auth->>Auth: Generate opaque refresh token (48 bytes)
    Auth->>DB: Persist SHA-256(refresh token) and family metadata
    DB-->>Auth: Refresh-token record saved
    Auth-->>API: Authentication result and cookie instructions
    API-->>Browser: 200 OK, Set-Cookie access_token & refresh_token (metadata JSON, Cache-Control no-store)
    Browser-->>Angular: Login response
    Angular->>Angular: Update user/authentication metadata signals
```

### What happens internally

1. Angular calls `GET /api/v1/auth/csrf` to initialize/obtain the CSRF cookie. The reported endpoint returns `204 No Content`; the token is delivered through the cookie mechanism, not a JSON token response.
2. The user submits credentials to `POST /api/v1/auth/login`.
3. The request includes the CSRF cookie automatically and the matching `X-XSRF-TOKEN` header from Angular.
4. Spring Security validates CSRF before allowing the login request through the security chain.
5. The authentication service authenticates the user and creates:
   - a signed access JWT with a five-minute lifetime;
   - a cryptographically random opaque refresh token with a seven-day lifetime.
6. The backend stores the **hash** of the refresh token and the lifecycle/family information. It does not store the raw refresh token.
7. The backend writes the access and refresh credentials into their respective HttpOnly cookies.
8. The JSON body contains user/session metadata, such as the user's name, role, or access expiry metadata. It does not contain the raw access token, raw refresh token, `token_type`, or `jti`.
9. Authentication responses use `Cache-Control: no-store` (and the reported implementation also sets `Pragma: no-cache`) so credentials and authentication metadata are not cached by intermediaries or the browser cache.

### Why the access token is not in the JSON response

If an access JWT is returned in JSON, Angular code can read it. That makes it easier for an XSS vulnerability or a compromised dependency to extract and exfiltrate the token. With an HttpOnly cookie, ordinary page JavaScript cannot read the access-token value.

This reduces one token-theft path; it does not make XSS harmless. Malicious JavaScript executing in the application's origin can still make authenticated requests because the browser will attach the cookie automatically.

---

## 5. Authenticated API request flow

For a normal protected `GET`, the browser attaches the access cookie automatically. Angular does not construct a Bearer header and does not need to know the JWT value.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Angular
    participant Browser
    participant API as Spring Boot API
    participant CSRF as CSRF filter
    participant Resolver as Cookie BearerTokenResolver
    participant JWT as Nimbus JWT decoder
    participant AZ as Authorization rules
    participant Service as Controller/service
    participant DB as PostgreSQL

    User->>Angular: Open protected page
    Angular->>Browser: GET /api/v1/auth/me (withCredentials=true)
    Browser->>API: GET /api/v1/auth/me (Cookie access_token=...)
    API->>CSRF: Evaluate request
    CSRF-->>API: GET is safe, no CSRF header required
    API->>Resolver: Resolve bearer credential
    Resolver->>Resolver: Read access_token cookie only
    Resolver-->>JWT: Supply JWT for authentication
    JWT->>JWT: Verify signature and validate claims
    JWT-->>AZ: Authenticated principal + authorities
    AZ->>AZ: Check endpoint access rules
    AZ-->>Service: Allow request
    Service->>DB: Query required business data (if needed)
    DB-->>Service: Result
    Service-->>Browser: 200 OK + response body
    Browser-->>Angular: API response
```

### Access-token validation

The access JWT is validated locally by Spring Security's Resource Server support and the Nimbus-backed decoder. The implementation reports validation of the JWT signature and relevant claims, including:

- `iss` — issuer;
- `aud` — intended audience;
- `exp` — expiration time;
- `nbf` — not-before time;
- `iat` — issued-at time;
- `jti` — unique token identifier;
- `sub` — subject/user identity;
- `token_type` — expected access-token type (`ACCESS`);
- role/authority claims used to build the authenticated principal's authorities.

The token is **signed, not encrypted**. Its payload can be decoded by anyone who obtains it. Do not put passwords, signing secrets, private data, or other confidential information in JWT claims.

The `jti` is useful as a unique identifier and for diagnostics or a future revocation strategy. In this design it is **not queried in the database on each request**.

### Why the API ignores `Authorization: Bearer`

The backend uses a cookie-only `BearerTokenResolver`. This makes the transport policy explicit: the access JWT must arrive in the `access_token` cookie. Sending the same JWT in an `Authorization: Bearer` header is intentionally rejected by this application.

This is a project-specific choice, not a general Spring Security requirement. It prevents accidentally maintaining two authentication transports with different browser/CSRF properties.

---

## 6. CSRF protection flow

Cookie authentication creates a CSRF concern: a browser may attach cookies to a request even when a different website caused the browser to send that request. `HttpOnly` does not solve CSRF.

The implementation uses a cookie-to-header pattern:

1. The backend makes an `XSRF-TOKEN` cookie available.
2. Angular can read that cookie because it is not HttpOnly.
3. Angular copies the value into the `X-XSRF-TOKEN` header for unsafe methods.
4. Spring Security validates the supplied token against the CSRF token associated with the request.

```mermaid
sequenceDiagram
    autonumber
    participant Angular
    participant Browser
    participant API as Spring Security
    participant Controller

    Angular->>API: GET /api/v1/auth/csrf
    API-->>Browser: Set-Cookie XSRF-TOKEN=...
    Note over Browser: Cookie is readable by same-origin Angular code

    Angular->>Browser: Read XSRF-TOKEN cookie
    Angular->>API: POST /api/v1/admin/users (Cookies access_token & XSRF-TOKEN, Header X-XSRF-TOKEN)
    API->>API: Compare/validate CSRF token
    alt CSRF token missing or invalid
        API-->>Angular: 403 Forbidden
    else CSRF token valid
        API->>API: Continue authentication and authorization
        API->>Controller: Invoke endpoint if authorized
        Controller-->>Angular: Success response
    end
```

### Which requests need the CSRF header?

- Safe methods such as `GET`, `HEAD`, and `OPTIONS` do not normally need the CSRF header.
- State-changing requests such as `POST`, `PUT`, `PATCH`, and `DELETE` must include the CSRF header.
- The reported implementation deliberately applies CSRF checks to login, registration, refresh, logout, and administrative mutations too.

A key Spring Security detail in this modernization was that Resource Server bearer-token handling can affect the CSRF matcher's behavior. The implementation explicitly configured the CSRF filter matcher through an `ObjectPostProcessor` so cookie-authenticated state-changing requests remain subject to CSRF validation. Keep regression tests for this behavior; do not remove that configuration casually.

**Do not confuse CSRF and authorization:** a missing/invalid CSRF token can produce `403` before the user's role is even evaluated. A user with a valid access JWT but insufficient permissions also receives `403`.

---

## 7. Refresh flow — token rotation

The access JWT expires after five minutes. Angular's interceptor handles an eligible `401` by attempting one refresh and retrying the original API request once. It should not loop indefinitely if refresh also fails.

The browser sends the refresh cookie only to matching `/api/v1/auth/...` endpoints. The refresh request also requires CSRF protection.

```mermaid
sequenceDiagram
    autonumber
    participant Angular
    participant Browser
    participant API as Spring Boot API
    participant Sec as Spring Security
    participant Auth as AuthenticationService
    participant DB as PostgreSQL

    Angular->>API: GET protected endpoint
    API-->>Angular: 401 Unauthorized (access JWT expired)
    Angular->>Browser: Acquire exclusive Web Lock (spring-security-jwt:auth-refresh)
    Browser->>API: GET /api/v1/auth/me (SKIP_AUTH_REFRESH=true)
    alt Access cookie already refreshed by another tab
        API-->>Browser: 200 OK (user metadata)
        Browser-->>Angular: Update session metadata, release lock
    else Access cookie still expired (401)
        API-->>Browser: 401 Unauthorized
        Browser->>API: GET /api/v1/auth/csrf
        API-->>Browser: 204 No Content + XSRF-TOKEN cookie
        Browser->>API: POST /api/v1/auth/refresh-token (Cookie refresh_token, Header X-XSRF-TOKEN)
        API->>Sec: Validate CSRF
        Sec-->>Auth: Allow refresh endpoint
        Auth->>Auth: Hash presented refresh token (SHA-256)
        Auth->>DB: Find and lock matching refresh record (FOR UPDATE)
        DB-->>Auth: Token status, expiry, family metadata
        Auth->>Auth: Verify token is active and valid
        Auth->>Auth: Generate replacement refresh token
        Auth->>Auth: Create new 5-minute access JWT
        Auth->>DB: Revoke/replace old record and save new token hash
        DB-->>Auth: Rotation committed
        Auth-->>API: New cookie values
        API-->>Browser: 200 OK, Set-Cookie new access_token and refresh_token
        Browser-->>Angular: Update metadata, release lock after cookies apply
    end
    Angular->>API: Retry original request once
    API-->>Angular: Original API response
```

### Refresh-token replay and reuse detection

A refresh token is intended to be used once. When a refresh token is successfully used, the backend rotates it and invalidates the previous token. The backend tracks token-family/lifecycle information and uses a database lock during the refresh operation to reduce race conditions.

If an already-used refresh token is presented again, the backend treats this as possible replay/reuse and revokes the associated token family. This is a security feature, but it has an operational consequence: two browser tabs refreshing at nearly the same time can race. A second request may look like reuse after the first request has already rotated the token.

The frontend serializes refresh attempts **within a tab** (`refreshInFlight$`) and **across browser tabs** using the Web Locks API (`navigator.locks.request('spring-security-jwt:auth-refresh', { mode: 'exclusive' }, ...)`). Inside the lock, Angular probes `GET /api/v1/auth/me` (with `SKIP_AUTH_REFRESH: true` to avoid recursion). If another tab already refreshed the shared cookies while this tab waited, `/auth/me` returns `200` and the waiting tab adopts the session metadata without rotating the refresh token again. Only a `401` from `/auth/me` triggers `GET /api/v1/auth/csrf` and `POST /api/v1/auth/refresh-token`, and the lock remains held until the refresh response finishes so the browser applies `Set-Cookie` headers before the next tab enters. Network errors, timeouts, and `5xx` errors from `/auth/me` never trigger token rotation or clear session state. If `navigator.locks` is unavailable, Angular fails safely with `CrossTabRefreshLockUnavailableError` instead of silently permitting concurrent refreshes.

### Why store a hash of the refresh token?

A refresh token is a high-value credential. Storing only its SHA-256 hash means a database leak does not directly expose the original reusable token. When a refresh request arrives, the server hashes the presented token and compares/looks up the hash.

The raw refresh token is delivered to the browser only through its HttpOnly cookie. It is not returned in the JSON response.

---

## 8. Logout and account/role changes

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Angular
    participant Browser
    participant API as Spring Boot API
    participant Auth as LogoutService
    participant DB as PostgreSQL

    User->>Angular: Click Logout
    Angular->>API: POST /api/v1/auth/logout (cookies + X-XSRF-TOKEN)
    API->>API: Validate CSRF and request security rules
    API->>Auth: Execute logout
    Auth->>DB: Revoke refresh-token family
    DB-->>Auth: Revocation committed
    Auth->>Auth: Clear access_token and refresh_token cookies
    Auth-->>API: Logout completed
    API-->>Browser: 204 No Content, clear-cookie headers (Max-Age=0)
    Browser-->>Angular: Logout response
    Angular->>Angular: Clear local user/authentication metadata
```

The logout service revokes the refresh-token family and clears the browser's access and refresh cookies. The frontend should only treat logout as complete after the server response confirms success; clearing the UI first and silently ignoring a server failure can leave a valid refresh credential active.

### The important stateless-JWT trade-off

Revoking a refresh-token family prevents future refreshes. It does **not** instantly invalidate an access JWT that has already been issued, because normal access authentication does not check a database revocation record.

Consequences:

- After logout, a copied access JWT can remain valid until its expiry (**5 minutes plus up to 30 seconds of configured clock-skew tolerance** in `JwtTimestampValidator`).
- After account deletion or role demotion, an already issued access JWT can remain usable until it expires.
- The next refresh/login uses the updated account state and cannot continue from a revoked refresh family.

This is an intentional trade-off for stateless access-token validation. If the product later requires immediate access-token revocation, add a stateful control such as a denylist/cache or a user/token version check. That would add a lookup or distributed state to the access request path and would change the current stateless design.

---

## 9. Backend authorization and RBAC

Authentication answers **“Who is making this request?”** Authorization answers **“Is this authenticated identity allowed to perform this operation?”** Both must be enforced by the backend.

The reported implementation has distinct `USER`, `CLIENT`, and `ADMIN` access behavior. Examples from the implemented test scenarios:

| Request/operation | USER | CLIENT | ADMIN |
|---|---:|---:|---:|
| `GET /api/v1/auth/me` | Allowed | Allowed | Allowed |
| User/admin management endpoints | Denied | Denied | Allowed where configured |
| Client-specific endpoints | Denied | Allowed | According to configured rule |
| Admin dashboard and admin user management | Denied | Denied | Allowed |

Reported admin capabilities include listing/filtering users, dashboard summary, creating users, updating roles, and deleting users, with safeguards against self-demotion and self-deletion.

Angular route guards and role-aware navigation improve the user experience, but they are **not security controls by themselves**. A user can call an API directly using Postman or curl. Spring Security and backend service rules must reject unauthorized requests regardless of what the Angular UI displays.

---

## 10. What happens in Postman?

Postman can authenticate to this backend. The browser cookie design does not mean only a browser can call the API. A client that possesses the required cookie values and sends the required CSRF header can make valid requests.

### Read-only request

For example:

```http
GET http://localhost:8080/api/v1/auth/me
Cookie: access_token=<access-jwt>
```

Expected result for a valid, unexpired access cookie: `200 OK`.

A `GET` request does not normally require the CSRF header.

### State-changing request

For a protected `POST`, `PUT`, `PATCH`, or `DELETE`, send both the authentication cookie and the CSRF pair:

```http
POST http://localhost:8080/api/v1/admin/users
Content-Type: application/json
Cookie: access_token=<access-jwt>; XSRF-TOKEN=<csrf-value>
X-XSRF-TOKEN: <same-csrf-value>
```

The exact JSON body depends on the endpoint. The CSRF cookie and header values must match.

### Common status codes

| Status | Typical meaning in this design |
|---|---|
| `200` / `201` / `204` | Request succeeded (depending on endpoint). |
| `401 Unauthorized` | Access cookie is missing, expired, malformed, invalid, or not accepted. A Bearer header is deliberately not the configured transport. |
| `403 Forbidden` | CSRF token is missing/invalid, or the authenticated user lacks the required role/authority. |

### Cookie matching matters

Cookies are scoped by host and path:

- Use the same hostname consistently. A cookie set for `localhost` is not sent to `127.0.0.1`.
- `access_token` must match the `/api/v1` path.
- `refresh_token` must match the `/api/v1/auth` path.
- The `Secure` cookie attribute requires HTTPS. The local profile is configured for HTTP; the production profile is not.

The access JWT should not be sent as `Authorization: Bearer ...` in this application. Put it in the `access_token` cookie instead.

---

## 11. Security boundaries: what this design does and does not solve

| Threat/concern | What the design provides | What it does not provide |
|---|---|---|
| JavaScript reading access token | `HttpOnly` prevents normal JavaScript access through `document.cookie`. | It does not hide the cookie from DevTools or the browser owner. |
| XSS | Reduces the ability to directly read and exfiltrate the access/refresh cookie values. | XSS can still issue authenticated requests from the trusted origin, alter page content, and potentially perform actions as the user. Use output encoding, CSP, dependency hygiene, and other XSS controls. |
| CSRF | Requires a valid CSRF cookie/header pair for state-changing cookie-authenticated requests. | CSRF protection does not stop XSS. |
| Access-token replay | Short 5-minute access lifetime (+ 30s clock-skew tolerance) limits the replay window. | A copied, still-valid access JWT can be replayed until expiry + skew window. |
| Refresh-token theft/replay | Opaque random refresh token, hash-at-rest, rotation, and reuse detection reduce risk. | A stolen current refresh cookie can still be used by an attacker until detected/revoked/expired. |
| Role escalation | Backend authorization checks roles/authorities. | Hiding admin links in Angular alone provides no security. |
| Immediate access-token revocation | Refresh-family revocation prevents future refreshes. | No per-request access-token revocation lookup exists; issued JWTs survive until expiry. |
| Postman/API clients | Valid cookie and CSRF values are accepted, which supports API testing. | This design does not prove that a request came from the official Angular UI. |

### DPoP / proof-of-possession is not part of this implementation

The current implementation is cookie-based JWT authentication, not DPoP. DPoP would require a separate proof-of-possession design and additional key management, request proof validation, replay protection, and token-binding behavior. It should not be described as implemented or claimed as a protection of this version.

---

## 12. Important code map

Use this table as a starting point when walking someone through the repository. Confirm exact package paths against the current branch because packages can move during modernization.

| File / area | Responsibility |
|---|---|
| `SecurityConfiguration.java` | Configures stateless Spring Security, authorization rules, cookie-only Bearer token resolution, CORS-related behavior, and the explicit CSRF matcher behavior. |
| `JwtConfig.java` | Configures Nimbus `JwtEncoder` / stateless `JwtDecoder` with HS256, `typ`, `iss`, `aud`, `exp`/`nbf` (30s skew), and `token_type=ACCESS` validation. Zero database lookup. |
| `JwtProperties.java` | Holds JWT expiry (5-min access / 7-day refresh) and cookie configuration. |
| `AccessTokenCookieService.java` | Creates, extracts, and clears the `access_token` HttpOnly cookie (`Path=/api/v1`). |
| `RefreshCookieService.java` | Creates, extracts, and clears the `refresh_token` HttpOnly cookie (`Path=/api/v1/auth`). |
| `TokenHashService.java` | Generates 48-byte `SecureRandom` opaque tokens and computes SHA-256 hex digests. |
| `ProductionCookieSecurityValidator.java` | Rejects unsafe production cookie configuration, including production with `Secure=false`. |
| `AuthenticationService.java` | Authenticates credentials, creates access/refresh credentials, persists refresh-token hash/lifecycle information, and sets cookies. |
| `AuthenticationResponse.java` | Defines the safe JSON response metadata; it does not expose raw token strings. |
| `AuthController.java` | Exposes login/refresh/logout/CSRF-related HTTP endpoints and applies no-store response behavior where configured. |
| `LogoutService.java` | Revokes the refresh-token family and clears the relevant HttpOnly authentication cookies. |
| `TokenRepository.java` | Supports refresh-token persistence/lifecycle operations. Access-token `jti` activity lookup methods were removed from the stateless access path. |
| `AuthService` (`angular/src/core/services/auth/auth.service.ts`) | Maintains metadata-only signals, coordinates cross-tab refresh with Web Locks (`spring-security-jwt:auth-refresh`) + `/auth/me` probe, and invokes auth endpoints without holding tokens. |
| `authInterceptor` (`angular/src/core/interceptors/auth/auth.interceptor.ts`) | Sets `withCredentials: true`, attaches `X-XSRF-TOKEN` on mutating requests, respects `SKIP_AUTH_REFRESH`, and performs one refresh + retry on eligible `401` responses. |
| `authGuard`, `noAuthGuard`, `adminGuard` | Functional guards awaiting `initializeSession()` for UX navigation; backend rules remain authoritative. |
| `application-dev.yml`, `application-prod.yml`, `application-test.yml` and environment example | Separate local, production, and test settings for cookie security and database behavior. |

---

## 13. Test scenarios to retain

These are the important security behaviors to preserve during future changes. A green UI build alone is not enough to validate authentication.

### Authentication and cookie transport

- Login succeeds with valid credentials and a valid CSRF token.
- Login response sets the access and refresh cookies.
- Login JSON does not expose raw access/refresh token values, `token_type`, or `jti`.
- `GET /api/v1/auth/me` succeeds with a valid access cookie.
- A request with only `Authorization: Bearer ...` is rejected.
- A request with no valid access cookie receives `401`.
- Browser JavaScript cannot read `access_token` or `refresh_token` through `document.cookie`; it can read `XSRF-TOKEN`.

### CSRF

- Missing CSRF token on login/register/refresh/logout is rejected.
- Missing CSRF token on administrative `POST`, `PUT`, `PATCH`, or `DELETE` is rejected.
- Correct CSRF cookie/header pair allows the request to proceed to authentication/authorization.
- Safe `GET` requests do not require the CSRF header.

### Refresh lifecycle

- A valid refresh cookie obtains a new access cookie and replacement refresh cookie.
- The old refresh token cannot be used again.
- Reuse of an old refresh token triggers the configured family-revocation behavior.
- A revoked/deleted/expired refresh record cannot be used to refresh.
- Concurrent refresh attempts from separate tabs are tested; the frontend should avoid accidental races.

### Authorization

- `USER` cannot access admin/user-management endpoints.
- `CLIENT` can access only its configured client endpoints.
- `ADMIN` can access configured admin endpoints.
- Backend rules reject unauthorized direct API calls even when a client manually constructs the request.
- Self-demotion and self-deletion safeguards behave as intended.

### Edge cases verified

1. Expired or malformed `access_token` cookies do not block `/auth/login`, `/auth/register`, `/auth/refresh-token`, `/auth/logout`, or `/auth/csrf` because `SecurityConfiguration.resolveAccessTokenFromCookie()` returns `null` for public auth endpoints.
2. Two independent tabs hitting `401` simultaneously serialize through the Web Locks API (`spring-security-jwt:auth-refresh`): only one refresh request executes and the second tab probes `/auth/me` to reuse the new access cookie without triggering reuse detection.
3. The backend still rejects direct competing refresh requests (`PostgresIntegrationTest.concurrentRefreshTokenRotationAllowsOnlyOneWinnerAndRevokesFamily`).
4. `JwtTimestampValidator` is configured with a **30-second clock-skew tolerance**, so the effective access-token lifetime is 5 minutes plus up to 30 seconds of skew.
5. Production schema initialization DDL is documented in [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md#production-database-initialization) and must be executed before starting with `ddl-auto: validate` (no Flyway).

### Credential rotation runbook

Earlier repository history contained database credentials and the original JWT signing key. Treat those values as compromised even after removal from current source files. Follow the step-by-step rotation runbook in [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md#credential-rotation-runbook) to:

1. Rotate `JWT_SECRET` using `openssl rand -base64 48` (≥ 32 decoded bytes; 48 recommended) and restart the backend — previously issued access JWTs immediately fail signature validation.
2. Rotate `DB_PASSWORD` via PostgreSQL administration (`\password <app_db_user>`), update secret stores, and restart the backend.
3. Revoke active refresh sessions in PostgreSQL (`UPDATE token SET expired = TRUE, revoked = TRUE, revoked_at = NOW() WHERE token_category = 'REFRESH' AND (expired = FALSE OR revoked = FALSE);`) so users must re-authenticate under the new environment.
4. Keep `spring-security-jwt-angular.env` untracked and never print, paste, or commit secret values. Rewriting Git history is a separate coordinated operation.

---

## 14. Database and deployment notes

### Database behavior

- Access JWTs are not persisted as active access-token rows and are not checked against PostgreSQL for every API call.
- Refresh-token hashes and related family/lifecycle data are persisted so refresh rotation, invalidation, and reuse detection can work.
- `PostgresIntegrationTest` and `PostgresFreshSchemaTest` run against real PostgreSQL (PostgreSQL 17 in CI). `PostgresFreshSchemaTest` uses an isolated temporary database because Hibernate 7's `PostgreSQLDialect` queries `information_schema.sequences` unqualified across schemas.
- Flyway migrations were removed by project decision. A fresh production database needs its schema initialized through the DDL in [spring-security-jwt/Readme.md](spring-security-jwt/Readme.md#production-database-initialization) before starting with `ddl-auto: validate`.

### Secrets

- JWT signing material must be provided through environment/configuration, not committed to source control.
- Earlier public Git history contained sensitive database/JWT values according to the project review. Treat those historical values as compromised: rotate them and do not reuse them. Deleting a secret from the latest source file does not remove it from Git history.
- Do not paste live JWTs, cookies, passwords, or signing keys into issue trackers, chat, screenshots, or documentation.

### Production topology

The reported production cookie settings assume the SPA and API are served from the same site through a reverse proxy. Verify the actual ingress/proxy, CORS allowed-origin configuration, `allowCredentials`, HTTPS termination, and forwarded-header behavior before deploying to a different topology.

---

## 15. Verification checklist

Always re-run these commands after any security-sensitive change:

- Backend (H2 + unit tests): `.\mvnw.cmd clean verify` (or `./mvnw -B clean verify`)
- Backend (with PostgreSQL integration & fresh-schema tests): set `POSTGRES_TEST_JDBC_URL`, `POSTGRES_TEST_USERNAME`, `POSTGRES_TEST_PASSWORD` and run `clean verify`
- Frontend: `npm ci`, `npm test -- --watch=false --browsers=ChromeHeadless`, `npm run build`
- See [MODERNIZATION_REPORT.md](MODERNIZATION_REPORT.md) for the latest recorded test run summary.

---

## 16. Interview explanation

### 30-second explanation

> “I implemented JWT authentication for an Angular SPA and Spring Boot API without exposing the access token to frontend JavaScript. The backend issues a short-lived signed JWT in an HttpOnly cookie and an opaque refresh token in a separate HttpOnly cookie. Spring Security extracts the access JWT from the cookie and validates its signature and claims locally, so normal access requests do not query the database. Refresh tokens are stored only as hashes and rotated on use, with reuse detection and family revocation. Because authentication uses cookies, I also enforce CSRF protection on state-changing requests. Backend role checks enforce USER, CLIENT, and ADMIN permissions independently of the Angular UI.”

### Questions you should be ready to answer

**1. Is the whole system stateless?**  
No. Access-token authentication is stateless: each access JWT is validated locally. Refresh-token lifecycle is stateful because the backend stores hashed refresh-token records for rotation, reuse detection, and revocation.

**2. Why use an HttpOnly cookie instead of localStorage?**  
JavaScript cannot read an HttpOnly cookie through `document.cookie`, reducing direct token extraction through XSS. The browser sends the cookie automatically. This requires CSRF protection and does not stop malicious JavaScript from making authenticated requests while running in the application origin.

**3. Why do we need CSRF if the cookie is HttpOnly?**  
HttpOnly controls JavaScript access to the cookie; it does not stop the browser attaching the cookie to a cross-site request. The CSRF cookie/header pair lets the backend reject state-changing requests that do not prove access to the expected CSRF token.

**4. Why is the refresh token opaque instead of another JWT?**  
The refresh credential needs rotation, one-time use, reuse detection, and family revocation. An opaque random token with a hashed server-side record makes that lifecycle explicit. The short-lived access JWT can still be validated locally.

**5. Why does the backend ignore the Authorization Bearer header?**  
The application intentionally has one access-token transport: the `access_token` cookie. The custom resolver reads that cookie only. Accepting both headers and cookies would create a second authentication path that needs consistent security behavior.

**6. What happens if someone steals an access JWT?**  
They may replay it until it expires. Its five-minute lifetime limits the window, but there is no immediate database revocation check. The design accepts that trade-off to keep access validation stateless.

**7. What happens if someone reuses an old refresh token?**  
The backend identifies the token as already used and invokes the configured token-family reuse/revocation behavior. This reduces the value of a stolen old refresh token. Simultaneous refresh requests must be coordinated to avoid false reuse detection.

**8. Does this prevent XSS?**  
No. HttpOnly prevents ordinary JavaScript from reading the cookie value, but XSS can still make authenticated requests from the trusted origin. XSS prevention remains necessary.

**9. Why can Postman call the API?**  
The API authenticates the credential, not the brand of client. Postman can send the same cookies and CSRF header. This design reduces exposure of tokens to frontend JavaScript; it does not prove that every request came from the official Angular app.

**10. Why not revoke an access token immediately on logout?**  
Immediate revocation requires server-side state on the access request path, such as a denylist/cache or token-version lookup. The current implementation avoids that lookup and accepts a maximum short access-token lifetime as its revocation window.

### Two concrete examples to explain

- **Normal protected read:** The user opens the profile page. The browser sends `access_token`; Spring Security validates the JWT and checks the role; the controller returns the profile. Angular never reads or adds the JWT to a header.
- **Expired access token:** The API returns `401`; Angular performs one CSRF-protected refresh call using the refresh cookie; the backend rotates the refresh token and issues a new access cookie; Angular retries the original request once.

---

## 17. Final architecture summary

```text
Angular SPA
  ├─ No access JWT in localStorage/sessionStorage or Angular state
  ├─ withCredentials enabled
  ├─ XSRF-TOKEN cookie -> X-XSRF-TOKEN header on unsafe methods
  └─ One controlled refresh + retry after eligible 401

Browser cookie jar
  ├─ access_token  : HttpOnly, 5 minutes, /api/v1
  ├─ refresh_token : HttpOnly, 7 days, /api/v1/auth
  └─ XSRF-TOKEN    : JavaScript-readable, /, copied into request header

Spring Boot + Spring Security
  ├─ Stateless security context; no Spring Session
  ├─ CSRF validation for state-changing cookie-authenticated requests
  ├─ Cookie-only BearerTokenResolver
  ├─ Nimbus JWT signature + claim validation
  ├─ Backend role/authority authorization
  └─ Authentication services for login, rotation, reuse detection, logout

PostgreSQL
  └─ Hashed refresh-token records and family/lifecycle state
     (no per-request access JWT/jti lookup)
```

**The core principle:** short-lived JWT access authentication is stateless; refresh-token lifecycle is stateful; cookies are protected with HttpOnly/Secure/SameSite attributes; and CSRF plus backend authorization are mandatory parts of the design—not optional frontend features.
