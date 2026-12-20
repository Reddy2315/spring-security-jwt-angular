import { TestBed } from '@angular/core/testing';
import { ActivatedRouteSnapshot, provideRouter, Router, RouterStateSnapshot, UrlTree } from '@angular/router';
import { Observable, of } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { adminGuard } from './admin.guard';

describe('adminGuard', () => {
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;
  const route = {} as ActivatedRouteSnapshot;
  const state = { url: '/admin/users' } as RouterStateSnapshot;

  beforeEach(() => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', [
      'initializeSession',
      'hasRole',
    ]);
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });
    router = TestBed.inject(Router);
  });

  it('redirects unauthenticated visitors to /login', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(false));
    const result$ = TestBed.runInInjectionContext(() => adminGuard(route, state)) as Observable<boolean | UrlTree>;
    result$.subscribe((res) => {
      expect(res instanceof UrlTree).toBeTrue();
      expect(router.serializeUrl(res as UrlTree)).toBe('/login');
      done();
    });
  });

  it('blocks USER role and redirects direct /admin/users navigation to /dashboard', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(true));
    authServiceSpy.hasRole.and.returnValue(false);
    const result$ = TestBed.runInInjectionContext(() => adminGuard(route, state)) as Observable<boolean | UrlTree>;
    result$.subscribe((res) => {
      expect(authServiceSpy.hasRole).toHaveBeenCalledWith('ADMIN');
      expect(res instanceof UrlTree).toBeTrue();
      expect(router.serializeUrl(res as UrlTree)).toBe('/dashboard');
      done();
    });
  });

  it('allows ADMIN role to activate admin routes', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(true));
    authServiceSpy.hasRole.and.returnValue(true);
    const result$ = TestBed.runInInjectionContext(() => adminGuard(route, state)) as Observable<boolean | UrlTree>;
    result$.subscribe((res) => {
      expect(res).toBeTrue();
      done();
    });
  });
});
