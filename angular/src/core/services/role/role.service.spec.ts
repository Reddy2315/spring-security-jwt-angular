import { signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { AuthService } from 'src/core/services/auth/auth.service';
import { RoleService } from './role.service';

describe('RoleService', () => {
  const roleSignal = signal<string | null>('CLIENT');

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [
        provideRouter([]),
        {
          provide: AuthService,
          useValue: {
            userRole: roleSignal.asReadonly(),
            hasRole: (r: string) => roleSignal() === r,
            hasAnyRole: (roles: string[]) => roles.includes(roleSignal() ?? ''),
          },
        },
      ],
    });
  });

  it('delegates role checks to AuthService signals', () => {
    const service = TestBed.inject(RoleService);
    expect(service.getUserRole()).toBe('CLIENT');
    expect(service.hasRole('CLIENT')).toBeTrue();
    expect(service.hasRole('ADMIN')).toBeFalse();
    expect(service.hasAnyRole(['ADMIN', 'CLIENT'])).toBeTrue();
  });
});
