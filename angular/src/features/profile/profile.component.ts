import { Component, DestroyRef, OnInit, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { MatButtonModule } from '@angular/material/button';
import { MatCardModule } from '@angular/material/card';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressBarModule } from '@angular/material/progress-bar';
import { RouterLink } from '@angular/router';
import { User } from 'src/core/models/User';
import { AuthService } from 'src/core/services/auth/auth.service';

@Component({
  selector: 'app-profile',
  templateUrl: './profile.component.html',
  styleUrls: ['./profile.component.css'],
  standalone: true,
  imports: [
    MatCardModule,
    MatButtonModule,
    MatIconModule,
    MatProgressBarModule,
    RouterLink,
  ],
})
export class ProfileComponent implements OnInit {
  private readonly authService = inject(AuthService);
  private readonly destroyRef = inject(DestroyRef);

  profile: User | null = null;
  loading = true;
  errorMessage = '';

  get backLink(): string {
    return this.authService.hasRole('ADMIN') ? '/admin' : '/dashboard';
  }

  ngOnInit(): void {
    this.loadProfile();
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

  loadProfile(): void {
    this.loading = true;
    this.errorMessage = '';
    this.authService
      .fetchCurrentUser()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: (user) => {
          this.profile = user;
          this.loading = false;
        },
        error: () => {
          this.loading = false;
          this.errorMessage = 'Failed to load profile information. Please try again.';
        },
      });
  }
}
