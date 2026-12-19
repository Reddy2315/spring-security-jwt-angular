import { HttpClient, HttpHeaders } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import {
  Observable,
  catchError,
  finalize,
  map,
  of,
  shareReplay,
  switchMap,
  tap,
} from 'rxjs';
import { AuthenticationRequest } from 'src/core/models/AuthenticationRequest';
import { AuthenticationResponse } from 'src/core/models/AuthentificationResponse';
import { RegisterRequest } from 'src/core/models/RegisterRequest';
import { User } from 'src/core/models/User';
import { environment } from 'src/environments/environment';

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
  private readonly apiUrl = environment.apiUrl;

  // Access token is kept strictly in memory — never persisted in localStorage.
  private readonly accessTokenSignal = signal<string | null>(null);
  private readonly currentUserSignal = signal<SessionUser | null>(null);
  private readonly sessionInitializedSignal = signal(false);

  private initRequest$: Observable<boolean> | null = null;
  private refreshInFlight$: Observable<string | null> | null = null;

  readonly currentUser = this.currentUserSignal.asReadonly();
  readonly isAuthenticated = computed(
    () => this.currentUserSignal() !== null && this.accessTokenSignal() !== null
  );
  readonly userRole = computed(() => this.currentUserSignal()?.role ?? null);
  readonly sessionInitialized = this.sessionInitializedSignal.asReadonly();

  getApiUrl(): string {
    return this.apiUrl;
  }

  getToken(): string | null {
    return this.accessTokenSignal();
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
      .pipe(
        map(() => void 0),
        catchError(() => of(void 0))
      );
  }

  /**
   * Attempts silent session restoration via the HttpOnly refresh cookie.
   * Safe to call repeatedly from route guards; caches completion until logout.
   */
  initializeSession(): Observable<boolean> {
    if (this.sessionInitializedSignal()) {
      return of(this.isAuthenticated());
    }
    if (this.initRequest$) {
      return this.initRequest$;
    }

    this.initRequest$ = this.refreshAccessToken().pipe(
      map((token) => token !== null),
      catchError(() => {
        this.clearSession();
        return of(false);
      }),
      tap(() => this.sessionInitializedSignal.set(true)),
      finalize(() => {
        this.initRequest$ = null;
      }),
      shareReplay(1)
    );
    return this.initRequest$;
  }

  login(auth: AuthenticationRequest): Observable<AuthenticationResponse> {
    return this.http
      .post<AuthenticationResponse>(`${this.apiUrl}/auth/login`, auth, {
        withCredentials: true,
      })
      .pipe(
        tap((response) => this.applyAuthResponse(response)),
        switchMap((response) =>
          this.ensureCsrfCookie().pipe(map(() => response))
        )
      );
  }

  register(data: RegisterRequest): Observable<AuthenticationResponse> {
    const payload: RegisterRequest = {
      username: data.username,
      password: data.password,
    };
    return this.http
      .post<AuthenticationResponse>(`${this.apiUrl}/auth/register`, payload, {
        withCredentials: true,
      })
      .pipe(
        tap((response) => this.applyAuthResponse(response)),
        switchMap((response) =>
          this.ensureCsrfCookie().pipe(map(() => response))
        )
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
   * Performs single-flight silent token rotation using the HttpOnly refresh cookie.
   */
  refreshAccessToken(): Observable<string | null> {
    if (this.refreshInFlight$) {
      return this.refreshInFlight$;
    }

    this.refreshInFlight$ = this.ensureCsrfCookie().pipe(
      switchMap(() =>
        this.http.post<AuthenticationResponse>(
          `${this.apiUrl}/auth/refresh-token`,
          {},
          { withCredentials: true }
        )
      ),
      map((response) => {
        this.applyAuthResponse(response);
        return response.access_token;
      }),
      catchError(() => {
        this.clearSession();
        return of(null);
      }),
      finalize(() => {
        this.refreshInFlight$ = null;
      }),
      shareReplay(1)
    );

    return this.refreshInFlight$;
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
      catchError(() => of(void 0)),
      tap(() => this.clearSession())
    );
  }

  clearSession(): void {
    this.accessTokenSignal.set(null);
    this.currentUserSignal.set(null);
    this.sessionInitializedSignal.set(true);
  }

  private applyAuthResponse(response: AuthenticationResponse): void {
    this.accessTokenSignal.set(response.access_token);
    this.currentUserSignal.set({
      username: response.name,
      role: response.role,
    });
    this.sessionInitializedSignal.set(true);
  }
}
