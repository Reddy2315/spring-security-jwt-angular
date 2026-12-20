import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, UrlTree } from '@angular/router';
import { Observable, of } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { noAuthGuard } from './no-auth.guard';

describe('noAuthGuard', () => {
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(() => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', ['initializeSession', 'hasRole']);
    authServiceSpy.hasRole.and.returnValue(false);
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });
    router = TestBed.inject(Router);
  });

  it('allows access when user is unauthenticated', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(false));
    const result = TestBed.runInInjectionContext(() => noAuthGuard({} as never, {} as never));
    (result as Observable<boolean | UrlTree>).subscribe((value) => {
      expect(value).toBeTrue();
      done();
    });
  });

  it('redirects to /dashboard for USER and /admin for ADMIN when already authenticated', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(true));
    authServiceSpy.hasRole.and.returnValue(false);
    const result = TestBed.runInInjectionContext(() => noAuthGuard({} as never, {} as never));
    (result as Observable<boolean | UrlTree>).subscribe((value) => {
      expect(router.serializeUrl(value as UrlTree)).toBe('/dashboard');
      authServiceSpy.hasRole.and.returnValue(true);
      const adminResult = TestBed.runInInjectionContext(() => noAuthGuard({} as never, {} as never));
      (adminResult as Observable<boolean | UrlTree>).subscribe((adminValue) => {
        expect(router.serializeUrl(adminValue as UrlTree)).toBe('/admin');
        done();
      });
    });
  });
});
