import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { PageEvent } from '@angular/material/paginator';
import { of, throwError } from 'rxjs';
import { AdminService } from 'src/core/services/admin/admin.service';
import { AuthService, SessionUser } from 'src/core/services/auth/auth.service';
import { AdminUsersComponent } from './admin-users.component';

describe('AdminUsersComponent', () => {
  let fixture: ComponentFixture<AdminUsersComponent>;
  let adminServiceSpy: jasmine.SpyObj<AdminService>;
  const currentUser = signal<SessionUser | null>({ username: 'admin1', role: 'ADMIN' });

  const mixedUsersResponse = {
    content: [
      { id: 1, username: 'admin1', role: 'ADMIN' },
      { id: 2, username: 'alice', role: 'USER' },
      { id: 3, username: 'partner1', role: 'CLIENT' },
    ],
    page: 0,
    size: 10,
    totalElements: 3,
    totalPages: 1,
  };

  beforeEach(async () => {
    adminServiceSpy = jasmine.createSpyObj<AdminService>('AdminService', [
      'getUsers',
      'createUser',
      'updateUserRole',
      'deleteUser',
    ]);
    adminServiceSpy.getUsers.and.returnValue(of(mixedUsersResponse));

    await TestBed.configureTestingModule({
      imports: [AdminUsersComponent],
      providers: [
        { provide: AdminService, useValue: adminServiceSpy },
        { provide: AuthService, useValue: { currentUser: currentUser.asReadonly() } },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AdminUsersComponent);
  });

  it('loads all roles by default without exposing passwords or tokens', () => {
    fixture.detectChanges();
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(adminServiceSpy.getUsers).toHaveBeenCalledWith({
      search: '',
      role: '',
      page: 0,
      size: 10,
    });
    expect(text).toContain('admin1');
    expect(text).toContain('ADMIN');
    expect(text).toContain('alice');
    expect(text).toContain('USER');
    expect(text).toContain('partner1');
    expect(text).toContain('CLIENT');
    expect(text).not.toContain('access_token');
    expect(text).not.toContain('refresh_token');
    expect(text).not.toContain('Bearer ');
  });

  it('filters by role and username search and resets to page 0', () => {
    fixture.detectChanges();
    fixture.componentInstance.page = 2;
    fixture.componentInstance.searchTerm = 'ali';
    fixture.componentInstance.onRoleFilterChange('USER');

    expect(adminServiceSpy.getUsers).toHaveBeenCalledWith({
      search: 'ali',
      role: 'USER',
      page: 0,
      size: 10,
    });
  });

  it('forwards pagination changes to backend', () => {
    fixture.detectChanges();
    fixture.componentInstance.onPageChange({ pageIndex: 1, pageSize: 25, length: 30 } as PageEvent);

    expect(adminServiceSpy.getUsers).toHaveBeenCalledWith({
      search: '',
      role: '',
      page: 1,
      size: 25,
    });
  });

  it('displays error alert cleanly when backend rejects user listing', () => {
    adminServiceSpy.getUsers.and.returnValue(throwError(() => ({ status: 403 })));
    fixture.detectChanges();

    const alert = (fixture.nativeElement as HTMLElement).querySelector('[role="alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.textContent).toContain('Failed to load users');
  });

  it('prevents self-demotion and self-deletion for the active admin', () => {
    fixture.detectChanges();
    expect(fixture.componentInstance.isSelf({ id: 1, username: 'admin1', role: 'ADMIN' })).toBeTrue();
    fixture.componentInstance.changeRole({ id: 1, username: 'admin1', role: 'ADMIN' }, 'USER');
    fixture.componentInstance.deleteUser({ id: 1, username: 'admin1', role: 'ADMIN' });

    expect(adminServiceSpy.updateUserRole).not.toHaveBeenCalled();
    expect(adminServiceSpy.deleteUser).not.toHaveBeenCalled();
  });
});
