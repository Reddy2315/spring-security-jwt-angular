import {
  HttpErrorResponse,
  HttpInterceptorFn,
  HttpRequest,
} from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, switchMap, throwError } from 'rxjs';
import { SKIP_AUTH_REFRESH } from 'src/core/http/auth-http-context';
import { AuthService } from 'src/core/services/auth/auth.service';

const PUBLIC_AUTH_PATHS = [
  '/auth/login',
  '/auth/register',
  '/auth/refresh-token',
  '/auth/logout',
  '/auth/csrf',
];

function readCookie(name: string): string | null {
  if (typeof document === 'undefined') {
    return null;
  }
  const match = document.cookie
    .split('; ')
    .find((row) => row.startsWith(`${name}=`));
  return match ? decodeURIComponent(match.substring(name.length + 1)) : null;
}

function isPublicAuthRequest(url: string): boolean {
  return PUBLIC_AUTH_PATHS.some((path) => url.includes(path));
}

function isApiRequest(url: string, apiUrl: string): boolean {
  return url.startsWith(apiUrl) || url.startsWith('/api/');
}

function cloneWithSecurityHeaders(
  req: HttpRequest<unknown>,
  apiUrl: string
): HttpRequest<unknown> {
  if (!isApiRequest(req.url, apiUrl)) {
    return req;
  }

  const headers: Record<string, string> = {};
  const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(
    req.method.toUpperCase()
  );
  if (isMutating) {
    const xsrfToken = readCookie('XSRF-TOKEN');
    if (xsrfToken && !req.headers.has('X-XSRF-TOKEN')) {
      headers['X-XSRF-TOKEN'] = xsrfToken;
    }
  }

  return req.clone({
    withCredentials: true,
    setHeaders: headers,
  });
}

export const authInterceptor: HttpInterceptorFn = (req, next) => {
  const authService = inject(AuthService);
  const router = inject(Router);
  const apiUrl = authService.getApiUrl();

  const securedReq = cloneWithSecurityHeaders(req, apiUrl);

  return next(securedReq).pipe(
    catchError((error: unknown) => {
      if (
        error instanceof HttpErrorResponse &&
        error.status === 401 &&
        isApiRequest(req.url, apiUrl) &&
        !isPublicAuthRequest(req.url) &&
        !req.context.get(SKIP_AUTH_REFRESH)
      ) {
        return authService.refreshAccessToken().pipe(
          switchMap((refreshed) => {
            if (!refreshed) {
              authService.clearSession();
              router.navigate(['/login']);
              return throwError(() => error);
            }
            const retryReq = cloneWithSecurityHeaders(req, apiUrl).clone({
              context: req.context.set(SKIP_AUTH_REFRESH, true),
            });
            return next(retryReq).pipe(
              catchError((retryError: unknown) => {
                if (
                  retryError instanceof HttpErrorResponse &&
                  retryError.status === 401
                ) {
                  authService.clearSession();
                  router.navigate(['/login']);
                }
                return throwError(() => retryError);
              })
            );
          })
        );
      }
      return throwError(() => error);
    })
  );
};
