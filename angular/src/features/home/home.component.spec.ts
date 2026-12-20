import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of, throwError } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { HomeComponent } from './home.component';

describe('HomeComponent', () => {
  let component: HomeComponent;
  let fixture: ComponentFixture<HomeComponent>;
  let authServiceSpy: jasmine.SpyObj<AuthService>;

  beforeEach(async () => {
    authServiceSpy = jasmine.createSpyObj<AuthService>('AuthService', ['user']);
    authServiceSpy.user.and.returnValue(
      of([
        { id: 1, username: 'alice', role: 'USER' },
        { id: 2, username: 'admin', role: 'ADMIN' },
      ])
    );

    await TestBed.configureTestingModule({
      imports: [HomeComponent],
      providers: [{ provide: AuthService, useValue: authServiceSpy }],
    }).compileComponents();

    fixture = TestBed.createComponent(HomeComponent);
    component = fixture.componentInstance;
    fixture.detectChanges();
  });

  it('loads users into the table on init', () => {
    expect(authServiceSpy.user).toHaveBeenCalledTimes(1);
    expect(component.dataSource.data.length).toBe(2);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('alice');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('ADMIN');
  });

  it('shows error banner when loading users fails', () => {
    authServiceSpy.user.and.returnValue(throwError(() => new Error('Network error')));
    component.getUsers();
    fixture.detectChanges();
    expect(component.errorMessage).toContain('Failed to load users');
  });
});
