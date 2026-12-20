import { HttpClient, HttpParams } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable } from 'rxjs';
import {
  AdminCreateUserPayload,
  AdminDashboardSummary,
  AdminUserQuery,
  PagedResponse,
  UserRole,
} from 'src/core/models/AdminModels';
import { User } from 'src/core/models/User';
import { environment } from 'src/environments/environment';

@Injectable({
  providedIn: 'root',
})
export class AdminService {
  private readonly http = inject(HttpClient);
  private readonly apiUrl = environment.apiUrl;

  getDashboardSummary(): Observable<AdminDashboardSummary> {
    return this.http.get<AdminDashboardSummary>(
      `${this.apiUrl}/admin/dashboard/summary`,
      { withCredentials: true }
    );
  }

  getUsers(query: AdminUserQuery = {}): Observable<PagedResponse<User>> {
    let params = new HttpParams()
      .set('page', String(query.page ?? 0))
      .set('size', String(query.size ?? 10));

    const trimmed = query.search?.trim();
    if (trimmed) {
      params = params.set('search', trimmed);
    }
    if (query.role) {
      params = params.set('role', query.role);
    }

    return this.http.get<PagedResponse<User>>(`${this.apiUrl}/admin/users`, {
      params,
      withCredentials: true,
    });
  }

  createUser(payload: AdminCreateUserPayload): Observable<User> {
    return this.http.post<User>(`${this.apiUrl}/admin/users`, payload, {
      withCredentials: true,
    });
  }

  updateUserRole(id: number, role: UserRole): Observable<User> {
    return this.http.put<User>(
      `${this.apiUrl}/admin/users/${id}/role`,
      { role },
      { withCredentials: true }
    );
  }

  deleteUser(id: number): Observable<void> {
    return this.http.delete<void>(`${this.apiUrl}/admin/users/${id}`, {
      withCredentials: true,
    });
  }
}
