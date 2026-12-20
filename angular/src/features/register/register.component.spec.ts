import { HttpErrorResponse } from '@angular/common/http';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { RegisterComponent } from './register.component';

describe('RegisterComponent', () => {
  let component: RegisterComponent;
  let fixture: ComponentFixture<RegisterComponent>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;
  let router: Router;

  beforeEach(async () => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', ['register']);
    await TestBed.configureTestingModule({
      imports: [RegisterComponent],
      providers: [
        provideRouter([]),
        { provide: AuthService, useValue: authServiceSpy },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(RegisterComponent);
    component = fixture.componentInstance;
    router = TestBed.inject(Router);
    spyOn(router, 'navigate');
    fixture.detectChanges();
  });

  it('does not expose any role selector or plaintext password in DOM', () => {
    const html = (fixture.nativeElement as HTMLElement).innerHTML;
    expect(html).not.toContain('mat-select');
    expect(html).not.toContain('ADMIN');

    component.validateForm.setValue({ username: 'alice', password: 'SuperSecretPassword!' });
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('SuperSecretPassword!');
  });

  it('enforces minimum username and password lengths', () => {
    component.validateForm.setValue({ username: 'ab', password: 'short' });
    expect(component.validateForm.invalid).toBeTrue();
    component.validateForm.setValue({ username: 'alice', password: 'ValidPassword1!' });
    expect(component.validateForm.valid).toBeTrue();
  });

  it('registers user and redirects to /dashboard on success', () => {
    authServiceSpy.register.and.returnValue(
      of({ name: 'alice', role: 'USER', expires_in: 300 })
    );
    component.validateForm.setValue({ username: 'alice', password: 'ValidPassword1!' });
    component.register();

    expect(authServiceSpy.register).toHaveBeenCalledWith({
      username: 'alice',
      password: 'ValidPassword1!',
    });
    expect(router.navigate).toHaveBeenCalledWith(['/dashboard']);
  });

  it('shows server error on registration failure', () => {
    authServiceSpy.register.and.returnValue(
      throwError(() => new HttpErrorResponse({ status: 409, error: { message: 'Username is already taken' } }))
    );
    component.validateForm.setValue({ username: 'alice', password: 'ValidPassword1!' });
    component.register();
    fixture.detectChanges();

    expect(component.errorMessage).toBe('Username is already taken');
  });
});
