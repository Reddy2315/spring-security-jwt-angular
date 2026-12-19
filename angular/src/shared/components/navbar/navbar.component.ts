import { Component, DestroyRef, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { MatButtonModule } from '@angular/material/button';
import { MatToolbarModule } from '@angular/material/toolbar';
import { Router, RouterLink } from '@angular/router';
import { AuthService } from 'src/core/services/auth/auth.service';

@Component({
  selector: 'app-navbar',
  templateUrl: './navbar.component.html',
  styleUrls: ['./navbar.component.css'],
  standalone: true,
  imports: [MatToolbarModule, MatButtonModule, RouterLink],
})
export class NavbarComponent {
  readonly authService = inject(AuthService);
  private readonly router = inject(Router);
  private readonly destroyRef = inject(DestroyRef);

  logoutError = '';
  isLoggingOut = false;

  logout(): void {
    if (this.isLoggingOut) {
      return;
    }
    this.logoutError = '';
    this.isLoggingOut = true;

    this.authService
      .logout()
      .pipe(takeUntilDestroyed(this.destroyRef))
      .subscribe({
        next: () => {
          this.isLoggingOut = false;
          this.router.navigate(['/login']);
        },
        error: () => {
          this.isLoggingOut = false;
          this.logoutError =
            'Logout failed on the server. Your session may still be active—please try again.';
        },
      });
  }
}
