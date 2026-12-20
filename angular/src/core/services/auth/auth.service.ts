import { HttpClient, HttpContext, HttpErrorResponse, HttpHeaders } from '@angular/common/http';
import { Injectable, InjectionToken, computed, inject, signal } from '@angular/core';
import {
  Observable,
  catchError,
  defer,
  finalize,
  firstValueFrom,
  map,
  of,
  shareReplay,
  switchMap,
  tap,
} from 'rxjs';
import { SKIP_AUTH_REFRESH } from 'src/core/http/auth-http-context';
import { AuthenticationRequest } from 'src/core/models/AuthenticationRequest';
import { AuthenticationResponse } from 'src/core/models/AuthentificationResponse';
import { RegisterRequest } from 'src/core/models/RegisterRequest';
import { User } from 'src/core/models/User';
import { environment } from 'src/environments/environment';

export const AUTH_REFRESH_LOCK_NAME = 'spring-security-jwt:auth-refresh';

export interface AuthRefreshLockManager {
  request<T>(
    name: string,
    options: { mode: 'exclusive' },
    callback: () => Promise<T>
  ): Promise<T>;
}

/**
 * Abstraction over the browser Web Locks API (`navigator.locks`) so multi-tab
 * refresh coordination can be tested deterministically with shared lock instances.
 * Returns `null` when the Web Locks API is unavailable so callers fail safely
 * instead of silently permitting concurrent refresh-token rotation.
 */
export const AUTH_REFRESH_LOCK = new InjectionToken<AuthRefreshLockManager | null>(
  'AUTH_REFRESH_LOCK',
  {
    providedIn: 'root',
    factory: () =>
      typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function'
        ? {
            request: async <T>(
              name: string,
              options: { mode: 'exclusive' },
              callback: () => Promise<T>
            ): Promise<T> => await navigator.locks.request(name, options, callback),
          }
        : null,
  }
);

export class CrossTabRefreshLockUnavailableError extends Error {
  constructor() {
    super(
      'Cross-tab session refresh requires the Web Locks API (navigator.locks). ' +
        'Use a modern browser over HTTPS or localhost.'
    );
    this.name = 'CrossTabRefreshLockUnavailableError';
  }
}

export interface SessionUser {
  username: string;
  role: string;
  id?: number;
}

@Injectable({
  providedIn: 'root',
})
export class AuthService {
  private readonly http = inject(HttpClient);
  private readonly refreshLock = inject(AUTH_REFRESH_LOCK);
  private readonly apiUrl = environment.apiUrl;

  // Both access and refresh tokens live strictly in HttpOnly cookies; Angular stores metadata only.
  private readonly currentUserSignal = signal<SessionUser | null>(null);
  private readonly sessionInitializedSignal = signal(false);

  private initRequest$: Observable<boolean> | null = null;
  private refreshInFlight$: Observable<boolean> | null = null;

  readonly currentUser = this.currentUserSignal.asReadonly();
  readonly isAuthenticated = computed(() => this.currentUserSignal() !== null);
  readonly userRole = computed(() => this.currentUserSignal()?.role ?? null);
  readonly sessionInitialized = this.sessionInitializedSignal.asReadonly();

  getApiUrl(): string {
    return this.apiUrl;
  }

  isLoggedIn(): boolean {
    return this.isAuthenticated();
  }

  hasRole(role: string): boolean {
    return this.currentUserSignal()?.role === role;
  }

  hasAnyRole(allowedRoles: string[]): boolean {
    const role = this.currentUserSignal()?.role;
    return role !== undefined && allowedRoles.includes(role);
  }

  ensureCsrfCookie(): Observable<void> {
    return this.http
      .get(`${this.apiUrl}/auth/csrf`, { withCredentials: true })
      .pipe(map(() => void 0));
  }

  /**
   * Restores the session via the shared cross-tab refresh coordinator.
   * Safe to call repeatedly from route guards; caches completion until logout.
   * Transient probe errors (network/timeout/5xx) or missing Web Locks do not clear session state.
   */
  initializeSession(): Observable<boolean> {
    if (this.sessionInitializedSignal()) {
      return of(this.isAuthenticated());
    }
    if (this.initRequest$) {
      return this.initRequest$;
    }

    this.initRequest$ = this.refreshAccessToken().pipe(
      catchError(() => of(this.isAuthenticated())),
      finalize(() => {
        this.initRequest$ = null;
      }),
      shareReplay(1)
    );
    return this.initRequest$;
  }

  login(auth: AuthenticationRequest): Observable<AuthenticationResponse> {
    return this.ensureCsrfCookie().pipe(
      switchMap(() =>
        this.http.post<AuthenticationResponse>(`${this.apiUrl}/auth/login`, auth, {
          withCredentials: true,
        })
      ),
      tap((response) => this.applyAuthResponse(response))
    );
  }

  register(data: RegisterRequest): Observable<AuthenticationResponse> {
    const payload: RegisterRequest = {
      username: data.username,
      password: data.password,
    };
    return this.ensureCsrfCookie().pipe(
      switchMap(() =>
        this.http.post<AuthenticationResponse>(`${this.apiUrl}/auth/register`, payload, {
          withCredentials: true,
        })
      ),
      tap((response) => this.applyAuthResponse(response))
    );
  }

  fetchCurrentUser(): Observable<User> {
    return this.http
      .get<User>(`${this.apiUrl}/auth/me`, { withCredentials: true })
      .pipe(
        tap((user) =>
          this.currentUserSignal.set({
            id: user.id,
            username: user.username,
            role: user.role,
          })
        )
      );
  }

  user(): Observable<User[]> {
    const headers = new HttpHeaders({
      'Content-Type': 'application/json',
    });
    return this.http.get<User[]>(`${this.apiUrl}/users`, {
      headers,
      withCredentials: true,
    });
  }

  /**
   * Performs single-flight, cross-tab coordinated session refresh.
   *
   * 1. Deduplicates concurrent callers inside this tab via `refreshInFlight$`.
   * 2. Acquires the exclusive same-origin Web Lock (`spring-security-jwt:auth-refresh`).
   * 3. Probes `GET /api/v1/auth/me` inside the lock so if another tab already refreshed
   *    the shared HttpOnly cookies while we waited, this tab adopts the fresh session
   *    without rotating the refresh token again.
   * 4. Only a `401` from the session probe initiates CSRF fetch + `POST /api/v1/auth/refresh-token`.
   *    Network failures, timeouts, and `5xx` errors are propagated without rotating tokens
   *    or clearing session state.
   * 5. Keeps the lock held until the refresh HTTP response finishes so the browser applies
   *    its `Set-Cookie` headers before the next waiting tab acquires the lock.
   */
  refreshAccessToken(): Observable<boolean> {
    if (this.refreshInFlight$) {
      return this.refreshInFlight$;
    }

    this.refreshInFlight$ = defer(() => this.runCrossTabRefresh()).pipe(
      finalize(() => {
        this.refreshInFlight$ = null;
      }),
      shareReplay(1)
    );

    return this.refreshInFlight$;
  }

  private runCrossTabRefresh(): Promise<boolean> {
    if (!this.refreshLock || typeof this.refreshLock.request !== 'function') {
      return Promise.reject(new CrossTabRefreshLockUnavailableError());
    }

    return this.refreshLock.request(
      AUTH_REFRESH_LOCK_NAME,
      { mode: 'exclusive' },
      async () => {
        try {
          const user = await firstValueFrom(this.probeCurrentUser());
          this.applySessionUser(user);
          return true;
        } catch (probeError: unknown) {
          if (!(probeError instanceof HttpErrorResponse) || probeError.status !== 401) {
            throw probeError;
          }
        }

        try {
          await firstValueFrom(this.ensureCsrfCookie());
          const response = await firstValueFrom(
            this.http.post<AuthenticationResponse>(
              `${this.apiUrl}/auth/refresh-token`,
              {},
              {
                withCredentials: true,
                context: new HttpContext().set(SKIP_AUTH_REFRESH, true),
              }
            )
          );
          this.applyAuthResponse(response);
          return true;
        } catch (refreshError: unknown) {
          if (
            refreshError instanceof HttpErrorResponse &&
            (refreshError.status === 401 || refreshError.status === 403)
          ) {
            this.clearSession();
            return false;
          }
          throw refreshError;
        }
      }
    );
  }

  private probeCurrentUser(): Observable<User> {
    return this.http.get<User>(`${this.apiUrl}/auth/me`, {
      withCredentials: true,
      context: new HttpContext().set(SKIP_AUTH_REFRESH, true),
    });
  }

  logout(): Observable<void> {
    return this.ensureCsrfCookie().pipe(
      switchMap(() =>
        this.http.post<void>(
          `${this.apiUrl}/auth/logout`,
          {},
          { withCredentials: true }
        )
      ),
      tap(() => this.clearSession())
    );
  }

  clearSession(): void {
    this.currentUserSignal.set(null);
    this.sessionInitializedSignal.set(true);
  }

  private applySessionUser(user: User): void {
    this.currentUserSignal.set({
      id: user.id,
      username: user.username,
      role: user.role,
    });
    this.sessionInitializedSignal.set(true);
  }

  private applyAuthResponse(response: AuthenticationResponse): void {
    this.currentUserSignal.set({
      username: response.name,
      role: response.role,
    });
    this.sessionInitializedSignal.set(true);
  }
}
