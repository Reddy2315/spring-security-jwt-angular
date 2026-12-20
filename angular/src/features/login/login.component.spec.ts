import { HttpErrorResponse } from '@angular/common/http';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { LoginComponent } from './login.component';

describe('LoginComponent', () => {
  let component: LoginComponent;
  let fixture: ComponentFixture<LoginComponent>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(async () => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', ['login']);
    await TestBed.configureTestingModule({
      imports: [LoginComponent],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(LoginComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
    spyOn(router, 'navigate');
    fixture.detectChanges();
  });

  it('never renders typed password in the DOM', () => {
    component.validateForm.setValue({ username: 'alice', password: 'SuperSecretPassword!' });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('SuperSecretPassword!');
  });

  it('navigates to /dashboard for USER and /admin for ADMIN on successful login', () => {
    authServiceSpy.login.and.returnValue(
      of({ name: 'alice', role: 'USER', expires_in: 300 })
    );
    component.validateForm.setValue({ username: 'alice', password: 'Password123!' });
    component.login();

    expect(authServiceSpy.login).toHaveBeenCalledWith({
      username: 'alice',
      password: 'Password123!',
    });
    expect(router.navigate).toHaveBeenCalledWith(['/dashboard']);

    authServiceSpy.login.and.returnValue(
      of({ name: 'admin1', role: 'ADMIN', expires_in: 300 })
    );
    component.validateForm.setValue({ username: 'admin1', password: 'Password123!' });
    component.login();
    expect(router.navigate).toHaveBeenCalledWith(['/admin']);
  });

  it('displays error message on failed login', () => {
    authServiceSpy.login.and.returnValue(
      throwError(() => new HttpErrorResponse({ status: 401, error: { message: 'Invalid credentials' } }))
    );
    component.validateForm.setValue({ username: 'alice', password: 'wrong' });
    component.login();
    fixture.detectChanges();

    expect(component.errorMessage).toBe('Invalid credentials');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Invalid credentials');
  });
});
