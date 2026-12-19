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

  it('logs in, keeps access token in memory only, and fetches CSRF cookie', () => {
    let resultRole = '';
    service.login({ username: 'alice', password: 'Password123!' }).subscribe((res) => {
      resultRole = res.role;
    });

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

    const csrfReq = httpMock.expectOne('/api/v1/auth/csrf');
    csrfReq.flush({ token: 'csrf-1', headerName: 'X-XSRF-TOKEN', parameterName: '_csrf' });

    expect(resultRole).toBe('USER');
    expect(service.isAuthenticated()).toBeTrue();
    expect(service.getToken()).toBe('access-jwt-1');
    expect(service.hasRole('USER')).toBeTrue();
    expect(localStorage.getItem('token')).toBeNull();
    expect(localStorage.getItem('role')).toBeNull();
  });

  it('registers without sending any role field', () => {
    service.register({ username: 'newuser', password: 'Password123!' }).subscribe();

    const req = httpMock.expectOne('/api/v1/auth/register');
    expect(req.request.body).toEqual({ username: 'newuser', password: 'Password123!' });
    expect('role' in req.request.body).toBeFalse();
    req.flush({ access_token: 'jwt-2', name: 'newuser', role: 'USER' });

    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    expect(service.hasRole('USER')).toBeTrue();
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

  it('logs out via backend and clears in-memory session', () => {
    service.login({ username: 'bob', password: 'Password123!' }).subscribe();
    httpMock.expectOne('/api/v1/auth/login').flush({
      access_token: 'jwt-bob',
      name: 'bob',
      role: 'ADMIN',
    });
    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    expect(service.isAuthenticated()).toBeTrue();

    service.logout().subscribe();
    httpMock.expectOne('/api/v1/auth/csrf').flush({});
    const logoutReq = httpMock.expectOne('/api/v1/auth/logout');
    expect(logoutReq.request.method).toBe('POST');
    expect(logoutReq.request.withCredentials).toBeTrue();
    logoutReq.flush(null, { status: 204, statusText: 'No Content' });

    expect(service.isAuthenticated()).toBeFalse();
    expect(service.getToken()).toBeNull();
    expect(service.userRole()).toBeNull();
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
});
