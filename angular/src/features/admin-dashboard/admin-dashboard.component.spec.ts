import { ComponentFixture, TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { of, throwError } from 'rxjs';
import { AdminService } from 'src/core/services/admin/admin.service';
import { AdminDashboardComponent } from './admin-dashboard.component';

describe('AdminDashboardComponent', () => {
  let fixture: ComponentFixture<AdminDashboardComponent>;
  let adminServiceSpy: jasmine.SpyObj<AdminService>;

  beforeEach(async () => {
    adminServiceSpy = jasmine.createSpyObj<AdminService>('AdminService', ['getDashboardSummary']);
    adminServiceSpy.getDashboardSummary.and.returnValue(
      of({
        totalUsers: 7,
        roleCounts: { USER: 4, ADMIN: 2, CLIENT: 1 },
      })
    );

    await TestBed.configureTestingModule({
      imports: [AdminDashboardComponent],
      providers: [provideRouter([]), { provide: AdminService, useValue: adminServiceSpy }],
    }).compileComponents();

    fixture = TestBed.createComponent(AdminDashboardComponent);
  });

  it('renders backend-supplied user and role counts', () => {
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="total-users"]')?.textContent?.trim()).toBe('7');
    expect(el.querySelector('[data-testid="user-count"]')?.textContent?.trim()).toBe('4');
    expect(el.querySelector('[data-testid="admin-count"]')?.textContent?.trim()).toBe('2');
    expect(el.querySelector('[data-testid="client-count"]')?.textContent?.trim()).toBe('1');
  });

  it('shows accessible error state when summary API fails', () => {
    adminServiceSpy.getDashboardSummary.and.returnValue(throwError(() => ({ status: 403 })));
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('[role="alert"]')).not.toBeNull();
  });
});
