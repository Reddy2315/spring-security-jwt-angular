import { TestBed } from '@angular/core/testing';
import { provideRouter, Router, UrlTree } from '@angular/router';
import { Observable, of } from 'rxjs';
import { AuthService } from '../../services/auth/auth.service';
import { authGuard } from './user.guard';

describe('authGuard', () => {
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(() => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', ['initializeSession']);
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    });
    router = TestBed.inject(Router);
  });

  it('allows access when session is authenticated', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(true));
    const result = TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    (result as Observable<boolean | UrlTree>).subscribe((value) => {
      expect(value).toBeTrue();
      done();
    });
  });

  it('redirects to /login when session is unauthenticated', (done) => {
    authServiceSpy.initializeSession.and.returnValue(of(false));
    const result = TestBed.runInInjectionContext(() => authGuard({} as never, {} as never));
    (result as Observable<boolean | UrlTree>).subscribe((value) => {
      expect(router.serializeUrl(value as UrlTree)).toBe('/login');
      done();
    });
  });
});
