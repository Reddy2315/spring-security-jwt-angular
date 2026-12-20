import { HttpContextToken } from '@angular/common/http';

/**
 * Marks an HTTP request as exempt from automatic 401 refresh-and-retry handling.
 * Used for the session probe inside the cross-tab refresh lock to prevent recursion.
 */
export const SKIP_AUTH_REFRESH = new HttpContextToken<boolean>(() => false);
