import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AuthService, SessionUser } from 'src/core/services/auth/auth.service';
import { DashboardComponent } from './dashboard.component';

describe('DashboardComponent', () => {
  let fixture: ComponentFixture<DashboardComponent>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;

  beforeEach(async () => {
    authServiceSpy = jasmine.createSpyObj<AuthService>(
      'AuthService',
      ['fetchCurrentUser', 'userRole'],
      { currentUser: signal<SessionUser | null>({ username: 'alice', role: 'USER' }).asReadonly() }
    );
    authServiceSpy.fetchCurrentUser.and.returnValue(of({ id: 5, username: 'alice', role: 'USER' }));
    authServiceSpy.userRole.and.returnValue('USER');

    await TestBed.configureTestingModule({
      imports: [DashboardComponent],
      providers: [provideRouter([]), { provide: AuthService, useValue: authServiceSpy }],
    }).compileComponents();

    fixture = TestBed.createComponent(DashboardComponent);
  });

  it('welcomes the user with subtle role badge and without tokens or admin controls', () => {
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('Welcome, alice');
    expect(text).toContain('#5');
    expect(text).toContain('USER');
    expect(text).not.toContain('Manage Users');
    expect(text).not.toContain('eyJ');
  });

  it('renders an alert when loading profile fails', () => {
    authServiceSpy.fetchCurrentUser.and.returnValue(throwError(() => ({ status: 500 })));
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).not.toBeNull();
  });
});
