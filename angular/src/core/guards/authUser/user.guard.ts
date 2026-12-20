import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { map } from 'rxjs';
import { AuthService } from '../../services/auth/auth.service';

export const authGuard: CanActivateFn = () => {
  const authService = inject(AuthService);
  const router = inject(Router);

  return authService
    .initializeSession()
    .pipe(
      map((authenticated) =>
        authenticated ? true : router.createUrlTree(['/login'])
      )
    );
};
