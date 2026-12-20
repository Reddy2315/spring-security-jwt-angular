# Angular Frontend Guide

Standalone **Angular 21.2** SPA integrated with the Spring Boot cookie-authenticated JWT backend under `/api/v1`.

For the full-stack overview, see the [root README](../README.md). For backend API, cookie, and CSRF details, see [spring-security-jwt/Readme.md](../spring-security-jwt/Readme.md).

---

## 1. Version & Prerequisites

Versions from `angular/package.json`:

- **Angular:** `^21.2.28` (`@angular/animations`, `common`, `compiler`, `core`, `forms`, `platform-browser`, `router`)
- **Angular Material / CDK:** `^21.2.14`
- **Angular CLI / Build:** `^21.2.34` (`@angular/build:application`)
- **TypeScript:** `~5.9.3`
- **RxJS:** `~7.8.0` | **Zone.js:** `~0.16.0` | **tslib:** `^2.8.1`
- **Testing:** Karma `~6.4.4`, Jasmine `~5.6.0`, `karma-chrome-launcher` `~3.2.0`
- **Node.js:** `22.x` LTS (and `npm`)
- **Browser:** Modern browser supporting the Web Locks API (`navigator.locks`) over HTTPS or `http://localhost` (ChromeHeadless required for CLI unit tests)

There is **no** `jwt-decode`, **no** `NgModule`, **no** class-based `HTTP_INTERCEPTORS`, **no** `LoginService`, and **no** token storage service in this application.

---

## 2. Application Architecture

```text
angular/src/
├── main.ts                                 # Standalone bootstrapApplication + routes + HTTP providers
├── environments/
│   ├── environment.ts                      # production: true, apiUrl: '/api/v1'
│   └── environment.development.ts          # production: false, apiUrl: '/api/v1'
├── app/                                    # Root AppComponent (Navbar + RouterOutlet)
├── core/
│   ├── guards/
│   │   ├── authUser/user.guard.ts          # authGuard (functional CanActivateFn)
│   │   ├── noAuth/no-auth.guard.ts         # noAuthGuard (functional CanActivateFn)
│   │   └── admin/admin.guard.ts            # adminGuard (functional CanActivateFn)
│   ├── http/
│   │   └── auth-http-context.ts            # SKIP_AUTH_REFRESH HttpContextToken
│   ├── interceptors/
│   │   └── auth/auth.interceptor.ts        # Functional HttpInterceptorFn
│   ├── models/                             # User, AdminModels, AuthenticationRequest, AuthentificationResponse, RegisterRequest
│   └── services/
│       ├── auth/auth.service.ts            # Signals, Web Locks refresh coordinator, auth API calls
│       ├── admin/admin.service.ts          # Admin dashboard summary & user management API calls
│       └── role/role.service.ts            # Thin helper delegating role checks to AuthService
├── shared/
│   ├── components/navbar/                  # Role-aware top toolbar & logout action
│   └── directives/role.directive.ts        # Structural directive for role-aware UI visibility
└── features/
    ├── login/                              # Login page
    ├── register/                           # Public registration page (USER role only)
    ├── dashboard/                          # Authenticated user dashboard
    ├── profile/                            # Authenticated user profile
    ├── admin-dashboard/                    # Lazy-loaded ADMIN metrics overview
    ├── admin-users/                        # Lazy-loaded ADMIN user management table & create form
    ├── home/                               # Legacy/feature component
    └── access/                             # Legacy/feature component
```

---

## 3. Security Model: Cookies vs JavaScript

- Angular **never receives or stores** the access JWT or refresh token.
- Angular **cannot read** the `HttpOnly` `access_token` or `refresh_token` cookies via `document.cookie`.
- Angular **can read** `XSRF-TOKEN` because the backend intentionally sets it with `HttpOnly=false` at `Path=/`.
- Every API request uses `withCredentials: true`, so the browser attaches `access_token` (on `/api/v1/**`) and `refresh_token` (on `/api/v1/auth/**`) automatically.
- `authInterceptor` reads `XSRF-TOKEN` and attaches it as the `X-XSRF-TOKEN` header on mutating API requests (`POST`, `PUT`, `PATCH`, `DELETE`).
- Angular signals hold **only non-sensitive session metadata** (`{ id?, username, role }`) — never authentication tokens, and never persisted to `localStorage` or `sessionStorage`.

---

## 4. Standalone Application Bootstrap

`src/main.ts` calls `bootstrapApplication(AppComponent, { providers: [...] })` with:

- `provideZoneChangeDetection({ eventCoalescing: true })`
- `provideRouter(routes)`
- `provideHttpClient(withInterceptors([authInterceptor]), withXsrfConfiguration({ cookieName: 'XSRF-TOKEN', headerName: 'X-XSRF-TOKEN' }))`

---

## 5. Route Configuration

Defined in `src/main.ts`:

| Path | Component | Guard | Loading |
| --- | --- | --- | --- |
| `/` | redirect → `dashboard` | — | — |
| `/dashboard` | `DashboardComponent` | `authGuard` | Eager |
| `/profile` | `ProfileComponent` | `authGuard` | Eager |
| `/admin` | `AdminDashboardComponent` | `adminGuard` | Lazy (`loadComponent`) |
| `/admin/users` | `AdminUsersComponent` | `adminGuard` | Lazy (`loadComponent`) |
| `/login` | `LoginComponent` | `noAuthGuard` | Eager |
| `/signup` | `RegisterComponent` | `noAuthGuard` | Eager |
| `**` | redirect → `dashboard` | — | — |

---

## 6. Route Guards

All guards are functional `CanActivateFn` guards awaiting `authService.initializeSession()`:

- **`authGuard`** (`core/guards/authUser/user.guard.ts`): Allows authenticated users; redirects others to `/login`.
- **`noAuthGuard`** (`core/guards/noAuth/no-auth.guard.ts`): Allows unauthenticated users to view `/login` and `/signup`; redirects authenticated `ADMIN` users to `/admin` and other authenticated users to `/dashboard`.
- **`adminGuard`** (`core/guards/admin/admin.guard.ts`): Redirects unauthenticated users to `/login`, authenticated non-`ADMIN` users to `/dashboard`, and allows `ADMIN` users.

Guards improve UX only — Spring Security enforces real authorization on every API endpoint.

---

## 7. `AuthService` & In-Memory Session Metadata

`core/services/auth/auth.service.ts` manages session state using Angular Signals:

- `currentUser`: readonly signal of `SessionUser | null` (`{ username, role, id? }`)
- `isAuthenticated`: computed boolean (`currentUserSignal() !== null`)
- `userRole`: computed `string | null`
- `sessionInitialized`: readonly boolean signal tracking whether initial restoration completed
- Helper methods: `getApiUrl()`, `isLoggedIn()`, `hasRole(role)`, `hasAnyRole(allowedRoles)`, `ensureCsrfCookie()`, `initializeSession()`, `login(auth)`, `register(data)`, `fetchCurrentUser()`, `user()`, `refreshAccessToken()`, `logout()`, `clearSession()`

No tokens or roles are written to `localStorage` or `sessionStorage`.

---

## 8. Functional HTTP Interceptor

`core/interceptors/auth/auth.interceptor.ts` (`authInterceptor: HttpInterceptorFn`):

- Matches API requests starting with `environment.apiUrl` (`/api/v1`) or `/api/`.
- Clones API requests with `withCredentials: true` and attaches `X-XSRF-TOKEN` (read from `document.cookie` for `XSRF-TOKEN`) on `POST`, `PUT`, `PATCH`, and `DELETE` requests if not already present.
- Never sets an `Authorization` header.
- On an HTTP `401` from a non-public API request without `SKIP_AUTH_REFRESH`:
  1. Calls `authService.refreshAccessToken()` (which acquires the cross-tab lock and probes `/auth/me` before refreshing).
  2. If refresh returns `false` (genuinely invalid/expired/reused refresh token), clears local session and navigates to `/login`.
  3. If refresh throws a transient error (network failure, timeout, `5xx`, or missing Web Locks API), propagates the error **without** clearing session state or redirecting to `/login`.
  4. If refresh returns `true`, retries the original request **once** with `SKIP_AUTH_REFRESH: true`. If the retry still returns `401`, clears session and redirects to `/login` (prevents infinite loops).
- Public auth endpoints (`/auth/login`, `/auth/register`, `/auth/refresh-token`, `/auth/logout`, `/auth/csrf`) never trigger refresh or session clearing on `401`.

---

## 9. Cross-Tab Refresh Coordination (Web Locks API)

Two browser tabs share the same `HttpOnly` cookies. Without coordination, both tabs reacting to an expired 5-minute access JWT simultaneously would send the same opaque refresh token, triggering backend reuse detection and revoking the user's session.

`AuthService` prevents this using **two layers**:

1. **In-tab single-flight (`refreshInFlight$`):** Deduplicates concurrent callers inside a single Angular tab.
2. **Cross-tab exclusive Web Lock (`AUTH_REFRESH_LOCK`):** Wraps the entire probe + refresh lifecycle in:
   ```ts
   navigator.locks.request('spring-security-jwt:auth-refresh', { mode: 'exclusive' }, async () => { ... })
   ```

### Sequence inside the lock

1. Acquire the exclusive same-origin lock `spring-security-jwt:auth-refresh`.
2. Probe `GET /api/v1/auth/me` with `withCredentials: true` and `SKIP_AUTH_REFRESH: true` (prevents recursive interception).
3. If `/auth/me` returns **`200`**, another tab already refreshed the shared cookies while this tab waited: update local `SessionUser` metadata and return `true` **without** rotating the refresh token again.
4. If `/auth/me` returns **`401`**, fetch `GET /api/v1/auth/csrf` and send `POST /api/v1/auth/refresh-token` (`withCredentials: true`, `SKIP_AUTH_REFRESH: true`).
5. Keep the lock held until the refresh HTTP response finishes so the browser applies `Set-Cookie` headers before the next tab enters the lock.
6. Update local metadata and release the lock automatically when the async callback resolves or rejects.
7. Non-`401` probe errors (network error `status: 0`, timeout, `5xx`) reject immediately **without** rotating tokens or clearing the session.
8. Only `401`/`403` from `/auth/refresh-token` clears session state and returns `false`.

### Unsupported Web Locks behavior

If `navigator.locks.request` is unavailable (for example, legacy browsers or non-localhost plain HTTP origins), `AUTH_REFRESH_LOCK` resolves to `null` and `refreshAccessToken()` fails safely with `CrossTabRefreshLockUnavailableError` instead of silently falling back to an in-tab mutex that would allow concurrent refreshes.

---

## 10. Core User Flows

- **Session initialization:** Guards call `initializeSession()`, which delegates to `refreshAccessToken()` so initial boot uses the exact same cross-tab lock and `/auth/me` probe as `401` recovery.
- **Login:** Calls `ensureCsrfCookie()` then `POST /api/v1/auth/login`; stores `{ name, role }` in signals.
- **Registration:** Calls `ensureCsrfCookie()` then `POST /api/v1/auth/register` with `{ username, password }` only (no role selector or role field).
- **Silent refresh:** Triggered automatically by `authInterceptor` on eligible `401` responses, coordinated across tabs via Web Locks.
- **Logout:** `NavbarComponent` calls `authService.logout()`, which fetches `/auth/csrf` and posts to `/auth/logout`. Local session state is cleared **only** after the backend confirms success; server failures keep local state and display an accessible error message.

---

## 11. Features & Role-Aware Navigation

- **Navbar (`shared/components/navbar/`):** Uses `AuthService` signals to show role-appropriate links (`ADMIN` sees Admin Dashboard & Users; authenticated users see Dashboard/Profile and Logout; unauthenticated users see Login/Sign up). Guards against duplicate logout clicks and surfaces server logout errors.
- **Role directive (`shared/directives/role.directive.ts`):** Structural directive backed by `RoleService` / `AuthService`.
- **Dashboard (`features/dashboard/`) & Profile (`features/profile/`):** Call `authService.fetchCurrentUser()` (`GET /api/v1/auth/me`) to display current server-verified account metadata.
- **Admin Dashboard (`features/admin-dashboard/`):** Lazy-loaded summary showing total users and role counts from `GET /api/v1/admin/dashboard/summary`.
- **Admin User Management (`features/admin-users/`):** Lazy-loaded management UI backed by `AdminService`: paginated table, search by username, filter by role, create user form (username 3–100 chars, password 8–128 chars, role select), inline role changes, and user deletion. Disables self-demotion and self-deletion controls (also enforced server-side).

---

## 12. Environment & Proxy Configuration

- `src/environments/environment.ts`: `{ production: true, apiUrl: '/api/v1' }`
- `src/environments/environment.development.ts`: `{ production: false, apiUrl: '/api/v1' }`
- `proxy.conf.json`:
  ```json
  {
    "/api": {
      "target": "http://localhost:8080",
      "secure": false,
      "changeOrigin": false
    }
  }
  ```

Using `/api/v1` with the dev proxy keeps Angular (`http://localhost:4200`) and the Spring Boot API same-origin so `HttpOnly` auth cookies and `XSRF-TOKEN` work without cross-site cookie issues.

---

## 13. Commands (`package.json`)

All commands below match `angular/package.json` verbatim:

```bash
cd angular

# Clean install matching package-lock.json
npm ci

# Start dev server with proxy (http://localhost:4200 -> /api proxied to http://localhost:8080)
npm start

# Watch development build
npm run watch

# Production build
npm run build

# Run unit tests (interactive Karma)
npm test

# Run unit tests once in headless Chrome (CI command)
npm test -- --watch=false --browsers=ChromeHeadless
```

---

## 14. Testing Overview

Karma/Jasmine specs cover:

- `AuthService` (CSRF-before-mutation flows, metadata-only state, no `localStorage`/`sessionStorage` tokens, logout error propagation, single-tab refresh, in-tab single-flight, **two independent tab clients sharing an exclusive lock with single-use reuse detection**, lock release on success & failure, network/`5xx` probe errors not triggering refresh, missing Web Locks failing safely, and native `navigator.locks` smoke test in ChromeHeadless)
- `authInterceptor` (`withCredentials`, `X-XSRF-TOKEN`, no `Authorization` header, no refresh on public `401`, refresh + single retry, no infinite loop on repeated `401`, `SKIP_AUTH_REFRESH` bypass, transient refresh errors not clearing session)
- Functional guards (`authGuard`, `noAuthGuard`, `adminGuard`)
- `RoleService` and `RoleDirective`
- Feature and shared components (`AppComponent`, `NavbarComponent`, `LoginComponent`, `RegisterComponent`, `DashboardComponent`, `ProfileComponent`, `AdminDashboardComponent`, `AdminUsersComponent`, `HomeComponent`, `AccessComponent`)

---

## 15. Security Limitations

- **Web Locks API required:** Browsers or non-secure HTTP (non-localhost) origins without `navigator.locks` fail safely during session refresh rather than risking concurrent refresh-token reuse revocation.
- **No immediate access-JWT revocation:** After logout or role changes, an already-copied access JWT remains valid until its short expiry (default 5 minutes + 30-second clock-skew tolerance).
- **XSS prevention still required:** `HttpOnly` prevents reading token cookies via `document.cookie`, but injected scripts running in the same origin can still trigger authenticated requests.
- **UI guards are UX only:** Real access control is enforced by Spring Security on the backend.
- **Dev-only npm audit advisories:** Run `npm audit --omit=dev --audit-level=high` to check runtime dependencies separately from CLI/Karma dev tooling.
