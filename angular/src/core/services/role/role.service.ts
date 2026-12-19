import { Injectable, inject } from '@angular/core';
import { AuthService } from 'src/core/services/auth/auth.service';

@Injectable({
  providedIn: 'root',
})
export class RoleService {
  private readonly authService = inject(AuthService);

  getUserRole(): string | null {
    return this.authService.userRole();
  }

  hasRole(role: string): boolean {
    return this.authService.hasRole(role);
  }

  hasAnyRole(roles: string[]): boolean {
    return this.authService.hasAnyRole(roles);
  }
}
