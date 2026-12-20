import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { map } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';

export const noAuthGuard: CanActivateFn = () => {
  const authService = inject(AuthService);
  const router = inject(Router);

  return authService
    .initializeSession()
    .pipe(
      map((authenticated) => {
        if (!authenticated) {
          return true;
        }
        return router.createUrlTree([
          authService.hasRole('ADMIN') ? '/admin' : '/dashboard',
        ]);
      })
    );
};
