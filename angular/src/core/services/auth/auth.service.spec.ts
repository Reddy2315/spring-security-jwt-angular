import { provideHttpClient } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { AuthService } from './auth.service';

describe('AuthService', () => {
  let service: AuthService;
  let httpMock: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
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

  it('initializes session via refresh cookie and handles unauthorized cleanly', () => {
    let initializedState: boolean | undefined;
    service.initializeSession().subscribe((state) => {
      initializedState = state;
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(initializedState).toBeFalse();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.sessionInitialized()).toBeTrue();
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

  it('restores session via HttpOnly cookies without receiving a JWT in JSON', () => {
    let initializedState: boolean | undefined;
    service.initializeSession().subscribe((state) => {
      initializedState = state;
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush(null, { status: 204, statusText: 'No Content' });
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.method).toBe('POST');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({
      name: 'alice',
      role: 'USER',
      expires_in: 300,
    });

    expect(initializedState).toBeTrue();
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.currentUser()).toEqual({ username: 'alice', role: 'USER' });
    expect(service.hasRole('USER')).toBeTrue();
  });

  it('shares a single in-flight refresh request across concurrent callers', () => {
    const results: boolean[] = [];
    service.refreshAccessToken().subscribe((ok) => results.push(ok));
    service.refreshAccessToken().subscribe((ok) => results.push(ok));

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    csrfReq.flush(null, { status: 204, statusText: 'No Content' });
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    refreshReq.flush({
      name: 'alice',
      role: 'USER',
      expires_in: 300,
    });

    expect(results).toEqual([true, true]);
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
