import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AuthService, SessionUser } from 'src/core/services/auth/auth.service';
import { NavbarComponent } from './navbar.component';

describe('NavbarComponent', () => {
  let fixture: ComponentFixture<NavbarComponent>;
  let authState: ReturnType<typeof signal<boolean>>;
  let userState: ReturnType<typeof signal<SessionUser | null>>;
  let logoutSpy: jasmine.Spy;
  let router: Router;

  beforeEach(async () => {
    authState = signal(false);
    userState = signal<SessionUser | null>(null);
    logoutSpy = jasmine.createSpy('logout').and.returnValue(of(void 0));

    await TestBed.configureTestingModule({
      imports: [NavbarComponent],
      providers: [
        provideRouter([]),
        {
          provide: AuthService,
          useValue: {
            isAuthenticated: authState.asReadonly(),
            currentUser: userState.asReadonly(),
            logout: logoutSpy,
          },
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(NavbarComponent);
    router = TestBed.inject(Router);
    spyOn(router, 'navigate');
  });

  it('shows LOGIN and REGISTER when signed out', () => {
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('LOGIN');
    expect(text).toContain('REGISTER');
    expect(text).not.toContain('LOGOUT');
  });

  it('shows user badge and navigates to /login after successful logout', () => {
    authState.set(true);
    userState.set({ username: 'alice', role: 'USER' });
    fixture.detectChanges();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('alice (USER)');
    expect(text).toContain('LOGOUT');

    fixture.componentInstance.logout();
    fixture.detectChanges();

    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).toBeNull();
  });

  it('displays alert and keeps authenticated UI without navigating when logout fails', () => {
    authState.set(true);
    userState.set({ username: 'alice', role: 'USER' });
    logoutSpy.and.returnValue(throwError(() => ({ status: 500 })));
    fixture.detectChanges();

    fixture.componentInstance.logout();
    fixture.detectChanges();

    const host = fixture.nativeElement as HTMLElement;
    const alert = host.querySelector('[role="alert"]');
    expect(router.navigate).not.toHaveBeenCalled();
    expect(host.textContent).toContain('alice (USER)');
    expect(host.textContent).toContain('LOGOUT');
    expect(alert).not.toBeNull();
    expect(alert?.textContent).toContain('Logout failed on the server');
  });

  it('clears error and navigates to /login when retry succeeds', () => {
    authState.set(true);
    userState.set({ username: 'alice', role: 'USER' });
    logoutSpy.and.returnValue(throwError(() => ({ status: 403 })));
    fixture.detectChanges();

    fixture.componentInstance.logout();
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).not.toBeNull();

    logoutSpy.and.returnValue(of(void 0));
    fixture.componentInstance.logout();
    fixture.detectChanges();

    expect(logoutSpy).toHaveBeenCalledTimes(2);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).toBeNull();
  });
});
