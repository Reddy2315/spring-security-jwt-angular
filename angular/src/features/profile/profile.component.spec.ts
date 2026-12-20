import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { ProfileComponent } from './profile.component';

describe('ProfileComponent', () => {
  let fixture: ComponentFixture<ProfileComponent>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;

  beforeEach(async () => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', [
      'fetchCurrentUser',
      'hasRole',
    ]);
    authServiceSpy.fetchCurrentUser.and.returnValue(of({ id: 9, username: 'alice', role: 'USER' }));
    authServiceSpy.hasRole.and.returnValue(false);

    await TestBed.configureTestingModule({
      imports: [ProfileComponent],
      providers: [provideRouter([]), { provide: AuthService, useValue: authServiceSpy }],
    }).compileComponents();

    fixture = TestBed.createComponent(ProfileComponent);
  });

  it('displays authenticated principal fields without tokens or password hashes', () => {
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('#9');
    expect(text).toContain('alice');
    expect(text).toContain('USER');
    expect(text).not.toContain('password');
    expect(text).not.toContain('eyJ');
  });

  it('displays alert on profile fetch error', () => {
    authServiceSpy.fetchCurrentUser.and.returnValue(throwError(() => ({ status: 500 })));
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).not.toBeNull();
  });
});
