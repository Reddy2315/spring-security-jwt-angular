import {
  HttpBackend,
  HttpErrorResponse,
  HttpEvent,
  HttpHandler,
  HttpRequest,
  HttpResponse,
  provideHttpClient,
} from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { createEnvironmentInjector, EnvironmentInjector } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { firstValueFrom, Observable, of, throwError } from 'rxjs';
import { SKIP_AUTH_REFRESH } from 'src/core/http/auth-http-context';
import {
  AUTH_REFRESH_LOCK,
  AUTH_REFRESH_LOCK_NAME,
  AuthRefreshLockManager,
  AuthService,
  CrossTabRefreshLockUnavailableError,
} from './auth.service';

interface RecordedLockEvent {
  name: string;
  mode: string;
  type: 'acquire' | 'release';
}

function createSharedExclusiveLock(): {
  lock: AuthRefreshLockManager;
  events: RecordedLockEvent[];
  activeCount: () => number;
  maxConcurrent: () => number;
} {
  let chain: Promise<void> = Promise.resolve();
  let active = 0;
  let max = 0;
  const events: RecordedLockEvent[] = [];

  const lock: AuthRefreshLockManager = {
    request<T>(
      name: string,
      options: { mode: 'exclusive' },
      callback: () => Promise<T>
    ): Promise<T> {
      const result = chain.then(async () => {
        active += 1;
        max = Math.max(max, active);
        events.push({ name, mode: options.mode, type: 'acquire' });
        try {
          return await callback();
        } finally {
          active -= 1;
          events.push({ name, mode: options.mode, type: 'release' });
        }
      });
      // Keep queue advancing even if callback rejects.
      chain = result.then(
        () => undefined,
        () => undefined
      );
      return result;
    },
  };

  return {
    lock,
    events,
    activeCount: () => active,
    maxConcurrent: () => max,
  };
}

function flushMicrotasks(): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, 0));
}

describe('AuthService', () => {
  let service: AuthService;
  let httpMock: HttpTestingController;
  let sharedLock: ReturnType<typeof createSharedExclusiveLock>;

  beforeEach(() => {
    sharedLock = createSharedExclusiveLock();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: AUTH_REFRESH_LOCK, useValue: sharedLock.lock },
      ],
    });
    service = TestBed.inject(AuthService);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('fetches CSRF cookie before login and stores only metadata (no tokens in state or storage)', () => {
    let resultRole = '';
    service.login({ username: 'alice', password: 'Password123!' }).subscribe((res) => {
      resultRole = res.role;
    });

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    expect(csrfReq.request.method).toBe('GET');
    expect(csrfReq.request.withCredentials).toBeTrue();
    httpMock.expectNone('/api/v1/auth/login');
    csrfReq.flush(null, { status: 204, statusText: 'No Content' });

    const loginReq = httpMock.expectOne('/api/v1/auth/login');
    expect(loginReq.request.method).toBe('POST');
    expect(loginReq.request.withCredentials).toBeTrue();
    loginReq.flush({
      name: 'alice',
      role: 'USER',
      expires_in: 300,
    });

    expect(resultRole).toBe('USER');
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.hasRole('USER')).toBeTrue();
    expect(service.currentUser()).toEqual({ username: 'alice', role: 'USER' });
    expect(localStorage.getItem('token')).toBeNull();
    expect(localStorage.getItem('role')).toBeNull();
    expect(sessionStorage.length).toBe(0);
  });

  it('does not submit login when CSRF initialization fails', () => {
    let capturedStatus: number | undefined;
    service.login({ username: 'alice', password: 'Password123!' }).subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({}, { status: 500, statusText: 'Server Error' });
    httpMock.expectNone('/api/v1/auth/login');

    expect(capturedStatus).toBe(500);
    expect(service.isAuthenticated()).toBeFalse();
  });

  it('fetches CSRF cookie before registering without sending any role field', () => {
    service.register({ username: 'newuser', password: 'Password123!' }).subscribe();

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/register');
    csrfReq.flush(null, { status: 204, statusText: 'No Content' });

    const req = httpMock.expectOne('/api/v1/auth/register');
    expect(req.request.body).toEqual({ username: 'newuser', password: 'Password123!' });
    expect('role' in req.request.body).toBeFalse();
    expect(req.request.withCredentials).toBeTrue();
    req.flush({ name: 'newuser', role: 'USER', expires_in: 300 });

    expect(service.hasRole('USER')).toBeTrue();
  });

  it('does not submit registration when CSRF initialization fails', () => {
    let capturedStatus: number | undefined;
    service.register({ username: 'newuser', password: 'Password123!' }).subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({}, { status: 503, statusText: 'Unavailable' });
    httpMock.expectNone('/api/v1/auth/register');

    expect(capturedStatus).toBe(503);
    expect(service.isAuthenticated()).toBeFalse();
  });

  it('propagates errors from ensureCsrfCookie instead of swallowing them', () => {
    let completed = false;
    let errored = false;
    service.ensureCsrfCookie().subscribe({
      next: () => {
        completed = true;
      },
      error: () => {
        errored = true;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({}, { status: 500, statusText: 'Server Error' });

    expect(completed).toBeFalse();
    expect(errored).toBeTrue();
  });

  it('initializes session via locked /auth/me probe, refreshes on 401, and handles invalid refresh cleanly', async () => {
    const initPromise = firstValueFrom(service.initializeSession());
    await flushMicrotasks();

    const probeReq = httpMock.expectOne('/api/v1/auth/me');
    expect(probeReq.request.withCredentials).toBeTrue();
    expect(probeReq.request.context.get(SKIP_AUTH_REFRESH)).toBeTrue();
    probeReq.flush({}, { status: 401, statusText: 'Unauthorized' });
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    await flushMicrotasks();

    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({}, { status: 401, statusText: 'Unauthorized' });

    const initializedState = await initPromise;
    expect(initializedState).toBeFalse();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.sessionInitialized()).toBeTrue();
    expect(sharedLock.activeCount()).toBe(0);
    expect(sharedLock.events.map((e) => e.type)).toEqual(['acquire', 'release']);
    expect(sharedLock.events[0].name).toBe(AUTH_REFRESH_LOCK_NAME);
  });

  it('fetches CSRF cookie, logs out via backend, and clears session only after success', () => {
    loginAs('bob', 'ADMIN');
    expect(service.isAuthenticated()).toBeTrue();

    let completed = false;
    service.logout().subscribe({
      next: () => {
        completed = true;
      },
    });

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/logout');
    csrfReq.flush(null, { status: 204, statusText: 'No Content' });

    const logoutReq = httpMock.expectOne('/api/v1/auth/logout');
    expect(logoutReq.request.method).toBe('POST');
    expect(logoutReq.request.withCredentials).toBeTrue();
    expect(service.isAuthenticated()).toBeTrue();

    logoutReq.flush(null, { status: 204, statusText: 'No Content' });

    expect(completed).toBeTrue();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.userRole()).toBeNull();
  });

  it('propagates 403 logout failure and preserves local session', () => {
    loginAs('bob', 'ADMIN');

    let capturedStatus: number | undefined;
    service.logout().subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    httpMock.expectOne('/api/v1/auth/logout').flush({}, { status: 403, statusText: 'Forbidden' });

    expect(capturedStatus).toBe(403);
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.userRole()).toBe('ADMIN');
  });

  it('propagates 500 logout failure and preserves local session', () => {
    loginAs('bob', 'ADMIN');

    let capturedStatus: number | undefined;
    service.logout().subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    httpMock.expectOne('/api/v1/auth/logout').flush({}, { status: 500, statusText: 'Server Error' });

    expect(capturedStatus).toBe(500);
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.userRole()).toBe('ADMIN');
  });

  it('does not call logout API and preserves session when CSRF fetch fails', () => {
    loginAs('bob', 'ADMIN');

    let capturedStatus: number | undefined;
    service.logout().subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({}, { status: 502, statusText: 'Bad Gateway' });
    httpMock.expectNone('/api/v1/auth/logout');

    expect(capturedStatus).toBe(502);
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.userRole()).toBe('ADMIN');
  });

  it('restores session via HttpOnly cookies without rotating when /auth/me probe succeeds', async () => {
    const initPromise = firstValueFrom(service.initializeSession());
    await flushMicrotasks();

    const probeReq = httpMock.expectOne('/api/v1/auth/me');
    expect(probeReq.request.method).toBe('GET');
    expect(probeReq.request.withCredentials).toBeTrue();
    probeReq.flush({ id: 7, username: 'alice', role: 'USER' });

    const initializedState = await initPromise;
    httpMock.expectNone('/api/v1/auth/refresh-token');

    expect(initializedState).toBeTrue();
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.currentUser()).toEqual({ id: 7, username: 'alice', role: 'USER' });
    expect(service.hasRole('USER')).toBeTrue();
    expect(sharedLock.activeCount()).toBe(0);
  });

  it('refreshes successfully in a single tab when /auth/me probe returns 401', async () => {
    const refreshPromise = firstValueFrom(service.refreshAccessToken());
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    await flushMicrotasks();

    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.method).toBe('POST');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({
      name: 'alice',
      role: 'USER',
      expires_in: 300,
    });

    const ok = await refreshPromise;
    expect(ok).toBeTrue();
    expect(service.currentUser()).toEqual({ username: 'alice', role: 'USER' });
    expect(sharedLock.activeCount()).toBe(0);
  });

  it('shares a single in-flight refresh request across concurrent callers inside one tab', async () => {
    const p1 = firstValueFrom(service.refreshAccessToken());
    const p2 = firstValueFrom(service.refreshAccessToken());
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/refresh-token').flush({
      name: 'alice',
      role: 'USER',
      expires_in: 300,
    });

    const results = await Promise.all([p1, p2]);
    expect(results).toEqual([true, true]);
    expect(sharedLock.events.map((e) => e.type)).toEqual(['acquire', 'release']);
    expect(sharedLock.activeCount()).toBe(0);
  });

  it('propagates network error from /auth/me probe without refreshing or clearing session', async () => {
    loginAs('alice', 'USER');

    const promise = firstValueFrom(service.refreshAccessToken());
    await flushMicrotasks();

    httpMock
      .expectOne('/api/v1/auth/me')
      .error(new ProgressEvent('error'), { status: 0, statusText: 'Network Error' });

    let caught: unknown;
    try {
      await promise;
    } catch (err) {
      caught = err;
    }

    httpMock.expectNone('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/refresh-token');
    expect(caught instanceof HttpErrorResponse).toBeTrue();
    expect((caught as HttpErrorResponse).status).toBe(0);
    expect(service.isAuthenticated()).toBeTrue();
    expect(sharedLock.activeCount()).toBe(0);
  });

  it('propagates 5xx error from /auth/me probe without refreshing or clearing session', async () => {
    loginAs('alice', 'USER');

    const promise = firstValueFrom(service.refreshAccessToken());
    await flushMicrotasks();

    httpMock
      .expectOne('/api/v1/auth/me')
      .flush({ message: 'Internal error' }, { status: 503, statusText: 'Service Unavailable' });

    let caught: unknown;
    try {
      await promise;
    } catch (err) {
      caught = err;
    }

    httpMock.expectNone('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/refresh-token');
    expect(caught instanceof HttpErrorResponse).toBeTrue();
    expect((caught as HttpErrorResponse).status).toBe(503);
    expect(service.isAuthenticated()).toBeTrue();
    expect(sharedLock.activeCount()).toBe(0);
  });

  it('releases the refresh lock even when refresh fails with 401 reuse detection', async () => {
    const promise = firstValueFrom(service.refreshAccessToken());
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });
    await flushMicrotasks();

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    await flushMicrotasks();

    httpMock
      .expectOne('/api/v1/auth/refresh-token')
      .flush({ message: 'Refresh token reuse detected' }, { status: 401, statusText: 'Unauthorized' });

    const ok = await promise;
    expect(ok).toBeFalse();
    expect(service.isAuthenticated()).toBeFalse();
    expect(sharedLock.activeCount()).toBe(0);
    expect(sharedLock.events.map((e) => e.type)).toEqual(['acquire', 'release']);
  });

  function loginAs(username: string, role: string): void {
    service.login({ username, password: 'Password123!' }).subscribe();
    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    httpMock.expectOne('/api/v1/auth/login').flush({
      name: username,
      role,
      expires_in: 300,
    });
  }
});

describe('AuthService cross-tab coordination', () => {
  it('serializes two independent tabs so only one refresh executes and the second uses the refreshed cookie', async () => {
    const sharedLock = createSharedExclusiveLock();
    const requestLog: Array<{ tab: string; method: string; url: string }> = [];

    // Shared browser cookie jar + single-use rotating refresh token with reuse detection.
    const cookieJar = {
      accessValid: false,
      currentRefresh: 'refresh-v1',
      familyRevoked: false,
      refreshCalls: 0,
      reuseDetected: false,
    };

    const createTabBackend = (tabName: string): HttpBackend => ({
      handle: (req: HttpRequest<unknown>): Observable<HttpEvent<unknown>> => {
        requestLog.push({ tab: tabName, method: req.method, url: req.url });

        if (req.url === '/api/v1/auth/csrf') {
          return of(new HttpResponse({ status: 204 }));
        }

        if (req.url === '/api/v1/auth/me') {
          if (cookieJar.accessValid) {
            return of(
              new HttpResponse({
                status: 200,
                body: { id: 42, username: 'alice', role: 'USER' },
              })
            );
          }
          return throwError(
            () => new HttpErrorResponse({ status: 401, statusText: 'Unauthorized', url: req.url })
          );
        }

        if (req.url === '/api/v1/auth/refresh-token') {
          cookieJar.refreshCalls += 1;
          const presented = cookieJar.currentRefresh;
          if (cookieJar.familyRevoked || presented !== 'refresh-v1') {
            cookieJar.familyRevoked = true;
            cookieJar.reuseDetected = true;
            return throwError(
              () => new HttpErrorResponse({ status: 401, statusText: 'Reuse Detected', url: req.url })
            );
          }

          // Simulate asynchronous refresh response latency before Set-Cookie is applied.
          return new Observable<HttpEvent<unknown>>((subscriber) => {
            setTimeout(() => {
              cookieJar.currentRefresh = 'refresh-v2';
              cookieJar.accessValid = true;
              subscriber.next(
                new HttpResponse({
                  status: 200,
                  body: { name: 'alice', role: 'USER', expires_in: 300 },
                })
              );
              subscriber.complete();
            }, 15);
          });
        }

        return throwError(
          () => new HttpErrorResponse({ status: 404, statusText: 'Not Found', url: req.url })
        );
      },
    });

    const createTabService = (tabName: string): AuthService => {
      const injector = createEnvironmentInjector(
        [
          provideHttpClient(),
          { provide: HttpBackend, useValue: createTabBackend(tabName) },
          { provide: AUTH_REFRESH_LOCK, useValue: sharedLock.lock },
          AuthService,
        ],
        TestBed.inject(EnvironmentInjector)
      );
      return injector.get(AuthService);
    };

    const tabA = createTabService('tab-A');
    const tabB = createTabService('tab-B');

    // Both independent tab instances encounter expired access JWT simultaneously.
    const [tabAResult, tabBResult] = await Promise.all([
      firstValueFrom(tabA.refreshAccessToken()),
      firstValueFrom(tabB.refreshAccessToken()),
    ]);

    expect(tabAResult).toBeTrue();
    expect(tabBResult).toBeTrue();
    expect(cookieJar.refreshCalls).toBe(1);
    expect(cookieJar.reuseDetected).toBeFalse();
    expect(cookieJar.familyRevoked).toBeFalse();

    // Exclusive lock: max 1 concurrent holder, released cleanly after both complete.
    expect(sharedLock.maxConcurrent()).toBe(1);
    expect(sharedLock.activeCount()).toBe(0);
    expect(sharedLock.events.map((e) => e.type)).toEqual([
      'acquire',
      'release',
      'acquire',
      'release',
    ]);

    // Verify exact order: Tab A refreshes first; Tab B probes /auth/me after acquiring lock and succeeds.
    expect(requestLog.map((r) => `${r.tab}:${r.method} ${r.url}`)).toEqual([
      'tab-A:GET /api/v1/auth/me',
      'tab-A:GET /api/v1/auth/csrf',
      'tab-A:POST /api/v1/auth/refresh-token',
      'tab-B:GET /api/v1/auth/me',
    ]);

    expect(tabA.currentUser()).toEqual({ username: 'alice', role: 'USER' });
    expect(tabB.currentUser()).toEqual({ id: 42, username: 'alice', role: 'USER' });
  });

  it('fails safely without calling refresh when Web Locks API is unavailable', async () => {
    TestBed.resetTestingModule();
    TestBed.configureTestingModule({
      providers: [
        provideHttpClient(),
        provideHttpClientTesting(),
        { provide: AUTH_REFRESH_LOCK, useValue: null },
      ],
    });

    const service = TestBed.inject(AuthService);
    const httpMock = TestBed.inject(HttpTestingController);

    let caught: unknown;
    try {
      await firstValueFrom(service.refreshAccessToken());
    } catch (err) {
      caught = err;
    }

    expect(caught instanceof CrossTabRefreshLockUnavailableError).toBeTrue();
    httpMock.expectNone('/api/v1/auth/me');
    httpMock.expectNone('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/refresh-token');
    httpMock.verify();
  });

  it('uses the browser Web Locks API natively in supported environments', async () => {
    if (typeof navigator === 'undefined' || typeof navigator.locks?.request !== 'function') {
      pending('Web Locks API not available in this test browser');
      return;
    }

    let refreshCount = 0;
    let accessValid = false;

    const createRealLockBackend = (): HttpBackend => ({
      handle: (req: HttpRequest<unknown>): Observable<HttpEvent<unknown>> => {
        if (req.url === '/api/v1/auth/csrf') {
          return of(new HttpResponse({ status: 204 }));
        }
        if (req.url === '/api/v1/auth/me') {
          return accessValid
            ? of(new HttpResponse({ status: 200, body: { id: 1, username: 'real', role: 'USER' } }))
            : throwError(() => new HttpErrorResponse({ status: 401, statusText: 'Unauthorized' }));
        }
        if (req.url === '/api/v1/auth/refresh-token') {
          refreshCount += 1;
          return new Observable<HttpEvent<unknown>>((subscriber) => {
            setTimeout(() => {
              accessValid = true;
              subscriber.next(
                new HttpResponse({
                  status: 200,
                  body: { name: 'real', role: 'USER', expires_in: 300 },
                })
              );
              subscriber.complete();
            }, 10);
          });
        }
        return throwError(() => new HttpErrorResponse({ status: 404, statusText: 'Not Found' }));
      },
    });

    const createTabWithRealLock = (): AuthService => {
      const injector = createEnvironmentInjector(
        [
          provideHttpClient(),
          { provide: HttpBackend, useValue: createRealLockBackend() },
          AuthService,
        ],
        TestBed.inject(EnvironmentInjector)
      );
      return injector.get(AuthService);
    };

    const tab1 = createTabWithRealLock();
    const tab2 = createTabWithRealLock();

    const results = await Promise.all([
      firstValueFrom(tab1.refreshAccessToken()),
      firstValueFrom(tab2.refreshAccessToken()),
    ]);

    expect(results).toEqual([true, true]);
    expect(refreshCount).toBe(1);
  });
});
