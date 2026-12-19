import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of } from 'rxjs';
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

  it('shows user badge and logs out cleanly when signed in', () => {
    authState.set(true);
    userState.set({ username: 'alice', role: 'USER' });
    fixture.detectChanges();

    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('alice (USER)');
    expect(text).toContain('LOGOUT');

    fixture.componentInstance.logout();
    expect(logoutSpy).toHaveBeenCalledTimes(1);
    expect(router.navigate).toHaveBeenCalledWith(['/login']);
  });
});
