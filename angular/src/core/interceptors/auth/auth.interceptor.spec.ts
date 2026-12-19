import { HttpClient, provideHttpClient, withInterceptors } from '@angular/common/http';
import {
  HttpTestingController,
  provideHttpClientTesting,
} from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { authInterceptor } from './auth.interceptor';

describe('authInterceptor', () => {
  let http: HttpClient;
  let httpMock: HttpTestingController;
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(() => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', [
      'getApiUrl',
      'getToken',
      'refreshAccessToken',
      'clearSession',
    ]);
    authServiceSpy.getApiUrl.and.returnValue('/api/v1');
    authServiceSpy.getToken.and.returnValue('initial-token');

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

  it('attaches Bearer token and withCredentials to protected API requests', () => {
    http.get('/api/v1/users').subscribe();

    const req = httpMock.expectOne('/api/v1/users');
    expect(req.request.withCredentials).toBeTrue();
    expect(req.request.headers.get('Authorization')).toBe('Bearer initial-token');
    req.flush([]);
  });

  it('does not attach Bearer or trigger refresh on public login 401', () => {
    let errored = false;
    http.post('/api/v1/auth/login', { username: 'a', password: 'b' }).subscribe({
      error: () => {
        errored = true;
      },
    });

    const req = httpMock.expectOne('/api/v1/auth/login');
    expect(req.request.headers.has('Authorization')).toBeFalse();
    req.flush({ message: 'Invalid credentials' }, { status: 401, statusText: 'Unauthorized' });

    expect(errored).toBeTrue();
    expect(authServiceSpy.refreshAccessToken).not.toHaveBeenCalled();
    expect(authServiceSpy.clearSession).not.toHaveBeenCalled();
    expect(router.navigate).not.toHaveBeenCalled();
  });

  it('refreshes and retries once when a protected API request returns 401', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of('refreshed-token'));

    let result: unknown;
    http.get('/api/v1/users').subscribe((data) => {
      result = data;
    });

    const first = httpMock.expectOne('/api/v1/users');
    first.flush({}, { status: 401, statusText: 'Unauthorized' });

    const retry = httpMock.expectOne('/api/v1/users');
    expect(retry.request.headers.get('Authorization')).toBe('Bearer refreshed-token');
    retry.flush([{ id: 1, username: 'alice', role: 'USER' }]);

    expect(authServiceSpy.refreshAccessToken).toHaveBeenCalledTimes(1);
    expect(result).toEqual([{ id: 1, username: 'alice', role: 'USER' }]);
  });

  it('clears session and redirects to /login when refresh fails', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of(null));

    http.get('/api/v1/users').subscribe({ error: () => undefined });

    httpMock.expectOne('/api/v1/users').flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(authServiceSpy.clearSession).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
  });

  it('does not loop infinitely if the retried request still returns 401', () => {
    authServiceSpy.refreshAccessToken.and.returnValue(of('refreshed-token'));

    let errored = false;
    http.get('/api/v1/users').subscribe({
      error: () => {
        errored = true;
      },
    });

    httpMock.expectOne('/api/v1/users').flush({}, { status: 401, statusText: 'Unauthorized' });
    const retry = httpMock.expectOne('/api/v1/users');
    expect(retry.request.headers.get('Authorization')).toBe('Bearer refreshed-token');
    retry.flush({}, { status: 401, statusText: 'Unauthorized' });

    expect(errored).toBeTrue();
    expect(authServiceSpy.refreshAccessToken).toHaveBeenCalledTimes(1);
    expect(authServiceSpy.clearSession).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
  });
});
