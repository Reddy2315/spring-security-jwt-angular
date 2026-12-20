import { HttpClient, HttpContext, HttpErrorResponse, provideHttpClient, withInterceptors } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of, throwError } from 'rxjs';
import { SKIP_AUTH_REFRESH } from 'src/core/http/auth-http-context';
import { AuthService } from 'src/core/services/auth/auth.service';
import { authInterceptor } from './auth.interceptor';

describe('authInterceptor', () => {
  let http: HttpClient;
  let httpMock: HttpTestingController;
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(() => {
    document.cookie = 'XSRF-TOKEN=test-xsrf-cookie; Path=/';
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', [
      'getApiUrl',
      'refreshAccessToken',
      'clearSession',
    ]);
    authServiceSpy.getApiUrl.and.returnValue('/api/v1');

    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        provideHttpClient(withInterceptors([authInterceptor])),
        provideHttpClientTesting(),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });

    http = TestBed.inject(HttpClient);
    httpMock = TestBed.inject(HttpTestingController);
    router = TestBed.inject(Router);
    spyOn(router, 'navigate');
  });

  afterEach(() => {
    httpMock.verify();
  });

  it('sends withCredentials without any Authorization header on protected API requests', () => {
    http.get('/api/v1/auth/me').subscribe();

    const req = httpMock.expectOne('/api/v1/auth/me');
    expect(req.request.withCredentials).toBeTrue();
    expect(req.request.headers.has('Authorization')).toBeFalse();
    req.flush({ id: 1, username: 'alice', role: 'USER' });
  });

  it('attaches X-XSRF-TOKEN header and withCredentials on mutating API requests', () => {
    http.post('/api/v1/admin/users', { username: 'bob' }).subscribe();

    const req = httpMock.expectOne('/api/v1/admin/users');
    expect(req.request.withCredentials).toBeTrue();
    expect(req.request.headers.has('Authorization')).toBeFalse();
    expect(req.request.headers.get('X-XSRF-TOKEN')).toBe('test-xsrf-cookie');
    req.flush({});
  });

  it('does not trigger refresh on public login 401', () => {
    let errored = false;
    http.post('/api/v1/auth/login', { username: 'a', password: 'b' }).subscribe({
      error: () => {
        errored = true;
      },
    });

    const req = httpMock.expectOne('/api/v1/auth/login');
    expect(req.request.headers.has('Authorization')).toBeFalse();
    expect(req.request.headers.get('X-XSRF-TOKEN')).toBe('test-xsrf-cookie');
    req.flush({ message: 'Invalid credentials' }, { status: 401, statusText: 'Unauthorized' });

    expect(errored).toBeTrue();
    expect(authServiceSpy.refreshAccessToken).not.toHaveBeenCalled();
    expect(authServiceSpy.clearSession).not.toHaveBeenCalled();
    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('refreshes cookies and retries once without Authorization header on 401', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of(true));

    let result: unknown;
    http.get('/api/v1/auth/me').subscribe((data) => {
      result = data;
    });

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });

    const retry = httpMock.expectOne('/api/v1/auth/me');
    expect(retry.request.withCredentials).toBeTrue();
    expect(retry.request.headers.has('Authorization')).toBeFalse();
    retry.flush({ id: 1, username: 'alice', role: 'USER' });

    expect(authServiceSpy.refreshAccessToken).toHaveBeenCalledTimes(1);
    expect(result).toEqual({ id: 1, username: 'alice', role: 'USER' });
  });

  it('clears session and redirects to /login when refresh fails', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of(false));

    http.get('/api/v1/auth/me').subscribe({ error: () => undefined });
    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(authServiceSpy.clearSession).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
  });

  it('does not loop infinitely if the retried request still returns 401', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of(true));

    let errored = false;
    http.get('/api/v1/auth/me').subscribe({
      error: () => {
        errored = true;
      },
    });

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });
    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(errored).toBeTrue();
    expect(authServiceSpy.refreshAccessToken).toHaveBeenCalledTimes(1);
    expect(authServiceSpy.clearSession).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
  });

  it('skips refresh when SKIP_AUTH_REFRESH context token is set (session probe)', () => {
    let capturedStatus: number | undefined;
    http
      .get('/api/v1/auth/me', {
        context: new HttpContext().set(SKIP_AUTH_REFRESH, true),
      })
      .subscribe({
        error: (err: HttpErrorResponse) => {
          capturedStatus = err.status;
        },
      });

    const req = httpMock.expectOne('/api/v1/auth/me');
    expect(req.request.withCredentials).toBeTrue();
    req.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(capturedStatus).toBe(401);
    expect(authServiceSpy.refreshAccessToken).not.toHaveBeenCalled();
    expect(authServiceSpy.clearSession).not.toHaveBeenCalled();
    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('does not clear session or redirect on transient error during refresh coordination', () => {
    const transientError = new HttpErrorResponse({ status: 503, statusText: 'Service Unavailable' });
    authServiceSpy.refreshAccessToken.and.returnValue(throwError(() => transientError));

    let capturedError: unknown;
    http.get('/api/v1/auth/me').subscribe({
      error: (err) => {
        capturedError = err;
      },
    });

    httpMock.expectOne('/api/v1/auth/me').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(capturedError).toBe(transientError);
    expect(authServiceSpy.clearSession).not.toHaveBeenCalled();
    expect(router.navigate).not.toHaveBeenCalled();
  });
});
