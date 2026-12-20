export type UserRole = 'USER' | 'ADMIN' | 'CLIENT';

export interface PagedResponse<T> {
  content: T[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface AdminDashboardSummary {
  totalUsers: number;
  roleCounts: Record<string, number>;
}

export interface AdminCreateUserPayload {
  username: string;
  password: string;
  role: UserRole;
}

export interface AdminUserQuery {
  search?: string;
  role?: UserRole | '';
  page?: number;
  size?: number;
}
