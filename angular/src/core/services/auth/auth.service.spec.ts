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

  it('fetches CSRF cookie before login and keeps access token in memory only', () => {
    let resultRole = '';
    service.login({ username: 'alice', password: 'Password123!' }).subscribe((res) => {
      resultRole = res.role;
    });

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    expect(csrfReq.request.method).toBe('GET');
    expect(csrfReq.request.withCredentials).toBeTrue();
    httpMock.expectNone('/api/v1/auth/login');
    csrfReq.flush({ token: 'csrf-1', headerName: 'X-XSRF-TOKEN', parameterName: '_csrf' });

    const loginReq = httpMock.expectOne('/api/v1/auth/login');
    expect(loginReq.request.method).toBe('POST');
    expect(loginReq.request.withCredentials).toBeTrue();
    loginReq.flush({
      access_token: 'access-jwt-1',
      name: 'alice',
      role: 'USER',
      token_type: 'Bearer',
      expires_in: 900,
    });

    expect(resultRole).toBe('USER');
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.getToken()).toBe('access-jwt-1');
    expect(service.hasRole('USER')).toBeTrue();
    expect(localStorage.getItem('token')).toBeNull();
    expect(localStorage.getItem('role')).toBeNull();
  });

  it('does not submit login when CSRF initialization fails', () => {
    let capturedStatus: number | undefined;
    service.login({ username: 'alice', password: 'Password123!' }).subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    csrfReq.flush({}, { status: 500, statusText: 'Server Error' });
    httpMock.expectNone('/api/v1/auth/login');

    expect(capturedStatus).toBe(500);
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.getToken()).toBeNull();
  });

  it('fetches CSRF cookie before registering without sending any role field', () => {
    service.register({ username: 'newuser', password: 'Password123!' }).subscribe();

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/register');
    csrfReq.flush({ token: 'csrf-2', headerName: 'X-XSRF-TOKEN', parameterName: '_csrf' });

    const req = httpMock.expectOne('/api/v1/auth/register');
    expect(req.request.body).toEqual({ username: 'newuser', password: 'Password123!' });
    expect('role' in req.request.body).toBeFalse();
    req.flush({ access_token: 'jwt-2', name: 'newuser', role: 'USER' });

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
    expect(service.getToken()).toBeNull();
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

    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(initializedState).toBeFalse();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.sessionInitialized()).toBeTrue();
  });

  it('fetches CSRF cookie, logs out via backend, and clears session only after success', () => {
    loginAs('bob', 'ADMIN', 'jwt-bob');
    expect(service.isAuthenticated()).toBeTrue();

    let completed = false;
    service.logout().subscribe({
      next: () => {
        completed = true;
      },
    });

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    httpMock.expectNone('/api/v1/auth/logout');
    csrfReq.flush({});

    const logoutReq = httpMock.expectOne('/api/v1/auth/logout');
    expect(logoutReq.request.method).toBe('POST');
    expect(logoutReq.request.withCredentials).toBeTrue();
    // Session must remain active until backend confirms logout.
    expect(service.isAuthenticated()).toBeTrue();

    logoutReq.flush(null, { status: 204, statusText: 'No Content' });

    expect(completed).toBeTrue();
    expect(service.isAuthenticated()).toBeFalse();
    expect(service.getToken()).toBeNull();
    expect(service.userRole()).toBeNull();
  });

  it('propagates 403 logout failure and preserves local session', () => {
    loginAs('bob', 'ADMIN', 'jwt-bob');

    let capturedStatus: number | undefined;
    service.logout().subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    httpMock
      .expectOne('/api/v1/auth/logout')
      .flush({}, { status: 403, statusText: 'Forbidden' });

    expect(capturedStatus).toBe(403);
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.getToken()).toBe('jwt-bob');
    expect(service.userRole()).toBe('ADMIN');
  });

  it('propagates 500 logout failure and preserves local session', () => {
    loginAs('bob', 'ADMIN', 'jwt-bob');

    let capturedStatus: number | undefined;
    service.logout().subscribe({
      error: (err) => {
        capturedStatus = err.status;
      },
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    httpMock
      .expectOne('/api/v1/auth/logout')
      .flush({}, { status: 500, statusText: 'Server Error' });

    expect(capturedStatus).toBe(500);
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.getToken()).toBe('jwt-bob');
    expect(service.userRole()).toBe('ADMIN');
  });

  it('does not call logout API and preserves session when CSRF fetch fails', () => {
    loginAs('bob', 'ADMIN', 'jwt-bob');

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
    expect(service.getToken()).toBe('jwt-bob');
    expect(service.userRole()).toBe('ADMIN');
  });

  it('restores session via HttpOnly refresh cookie after reload or restart', () => {
    let initializedState: boolean | undefined;
    service.initializeSession().subscribe((state) => {
      initializedState = state;
    });

    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    expect(refreshReq.request.method).toBe('POST');
    expect(refreshReq.request.withCredentials).toBeTrue();
    refreshReq.flush({
      access_token: 'restored-jwt',
      name: 'alice',
      role: 'USER',
      token_type: 'Bearer',
      expires_in: 900,
    });

    expect(initializedState).toBeTrue();
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.getToken()).toBe('restored-jwt');
    expect(service.hasRole('USER')).toBeTrue();
  });

  it('shares a single in-flight refresh request across concurrent callers', () => {
    const results: Array<string | null> = [];
    service.refreshAccessToken().subscribe((t) => results.push(t));
    service.refreshAccessToken().subscribe((t) => results.push(t));

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    csrfReq.flush({});
    const refreshReq = httpMock.expectOne('/api/v1/auth/refresh-token');
    refreshReq.flush({
      access_token: 'shared-jwt',
      name: 'alice',
      role: 'USER',
      token_type: 'Bearer',
      expires_in: 900,
    });

    expect(results).toEqual(['shared-jwt', 'shared-jwt']);
  });

  function loginAs(username: string, role: string, accessToken: string): void {
    service.login({ username, password: 'Password123!' }).subscribe();
    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    httpMock.expectOne('/api/v1/auth/login').flush({
      access_token: accessToken,
      name: username,
      role,
    });
  }
});
