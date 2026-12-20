import { HttpErrorResponse } from '@angular/common/http';
import { Component, DestroyRef, OnInit, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormBuilder, FormsModule, ReactiveFormsModule, Validators } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCardModule } from '@angular/material/card';
import { MatFormFieldModule } from '@angular/material/form-field';
import { MatIconModule } from '@angular/material/icon';
import { MatInputModule } from '@angular/material/input';
import { MatPaginatorModule, PageEvent } from '@angular/material/paginator';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { MatSelectModule } from '@angular/material/select';
import { MatTableModule } from '@angular/material/table';
import { UserRole } from 'src/core/models/AdminModels';
import { User } from 'src/core/models/User';
import { AdminService } from 'src/core/services/admin/admin.service';
import { AuthService } from 'src/core/services/auth/auth.service';

@Component({
  selector: 'app-admin-users',
  templateUrl: './admin-users.component.html',
  styleUrls: ['./admin-users.component.css'],
  standalone: true,
  imports: [
    FormsModule,
    ReactiveFormsModule,
    MatButtonModule,
    MatCardModule,
    MatFormFieldModule,
    MatIconModule,
    MatInputModule,
    MatPaginatorModule,
    MatProgressBarModule,
    MatSelectModule,
    MatTableModule,
  ],
})
export class AdminUsersComponent implements OnInit {
  private readonly adminService = inject(AdminService);
  private readonly authService = inject(AuthService);
  private readonly fb = inject(FormBuilder);
  private readonly destroyRef = inject(DestroyRef);

  readonly roles: UserRole[] = ['USER', 'ADMIN', 'CLIENT'];
  readonly displayedColumns: string[] = ['id', 'username', 'role', 'actions'];

  users: User[] = [];
  totalElements = 0;
  page = 0;
  size = 10;
  searchTerm = '';
  selectedRole: UserRole | '' = '';

  loading = false;
  errorMessage = '';
  successMessage = '';
  showCreateForm = false;
  busyUserId: number | null = null;
  creating = false;

  readonly createForm = this.fb.nonNullable.group({
    username: ['', [Validators.required, Validators.minLength(3), Validators.maxLength(100)]],
    password: ['', [Validators.required, Validators.minLength(8), Validators.maxLength(128)]],
    role: ['USER' as UserRole, [Validators.required]],
  });

  ngOnInit(): void {
    this.loadUsers();
  }

  isSelf(user: User): boolean {
    return user.username === this.authService.currentUser()?.username;
  }

  roleBadgeClass(role: string): string {
    switch (role) {
      case 'ADMIN':
        return 'role-badge role-badge-admin';
      case 'CLIENT':
        return 'role-badge role-badge-client';
      default:
        return 'role-badge role-badge-user';
    }
  }

  loadUsers(): void {
    this.loading = true;
    this.errorMessage = '';
    this.adminService
      .getUsers({
        search: this.searchTerm,
        role: this.selectedRole,
        page: this.page,
        size: this.size,
      })
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (response) => {
          this.users = response.content;
          this.totalElements = response.totalElements;
          this.page = response.page;
          this.size = response.size;
          this.loading = false;
        },
        error: () => {
          this.users = [];
          this.totalElements = 0;
          this.loading = false;
          this.errorMessage = 'Failed to load users. Please ensure you have admin permissions and try again.';
        },
      });
  }

  onSearch(): void {
    this.page = 0;
    this.loadUsers();
  }

  onRoleFilterChange(role: UserRole | ''): void {
    this.selectedRole = role;
    this.page = 0;
    this.loadUsers();
  }

  clearFilters(): void {
    this.searchTerm = '';
    this.selectedRole = '';
    this.page = 0;
    this.loadUsers();
  }

  onPageChange(event: PageEvent): void {
    this.page = event.pageIndex;
    this.size = event.pageSize;
    this.loadUsers();
  }

  toggleCreateForm(): void {
    this.showCreateForm = !this.showCreateForm;
    this.errorMessage = '';
    this.successMessage = '';
  }

  createUser(): void {
    if (this.createForm.invalid || this.creating) {
      return;
    }
    this.creating = true;
    this.errorMessage = '';
    this.successMessage = '';
    this.adminService
      .createUser(this.createForm.getRawValue())
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (created) => {
          this.creating = false;
          this.createForm.reset({ username: '', password: '', role: 'USER' });
          this.showCreateForm = false;
          this.successMessage = `Created user "${created.username}" (${created.role}).`;
          this.loadUsers();
        },
        error: (err: HttpErrorResponse) => {
          this.creating = false;
          this.errorMessage =
            err.error?.message ||
            (Array.isArray(err.error?.errors) ? err.error.errors.join(', ') : '') ||
            'Failed to create user.';
        },
      });
  }

  changeRole(user: User, newRole: UserRole): void {
    if (this.isSelf(user) || user.role === newRole || this.busyUserId !== null) {
      return;
    }
    this.busyUserId = user.id;
    this.errorMessage = '';
    this.successMessage = '';
    this.adminService
      .updateUserRole(user.id, newRole)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (updated) => {
          this.busyUserId = null;
          this.successMessage = `Updated role for "${updated.username}" to ${updated.role}.`;
          this.loadUsers();
        },
        error: (err: HttpErrorResponse) => {
          this.busyUserId = null;
          this.errorMessage = err.error?.message || 'Failed to update user role.';
        },
      });
  }

  deleteUser(user: User): void {
    if (this.isSelf(user) || this.busyUserId !== null) {
      return;
    }
    this.busyUserId = user.id;
    this.errorMessage = '';
    this.successMessage = '';
    this.adminService
      .deleteUser(user.id)
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.busyUserId = null;
          this.successMessage = `Deleted user "${user.username}".`;
          if (this.users.length === 1 && this.page > 0) {
            this.page -= 1;
          }
          this.loadUsers();
        },
        error: (err: HttpErrorResponse) => {
          this.busyUserId = null;
          this.errorMessage = err.error?.message || 'Failed to delete user.';
        },
      });
  }
}
