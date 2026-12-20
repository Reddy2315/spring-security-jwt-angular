import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { AuthService } from 'src/core/services/auth/auth.service';
import { RoleDirective } from './role.directive';

@Component({
  standalone: true,
  imports: [RoleDirective],
  template: `<button *appRole="['ADMIN']" id="admin-btn">ADMIN</button>`,
})
class TestHostComponent {}

describe('RoleDirective', () => {
  const roleSignal = signal<string | null>('USER');

  beforeEach(async () => {
    roleSignal.set('USER');
    await TestBed.configureTestingModule({
      imports: [TestHostComponent],
      providers: [
        {
          provide: AuthService,
          useValue: { userRole: roleSignal.asReadonly() },
        },
      ],
    }).compileComponents();
  });

  it('hides content for unauthorized roles and shows it when role updates to allowed', () => {
    const fixture = TestBed.createComponent(TestHostComponent);
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('#admin-btn')).toBeNull();

    roleSignal.set('ADMIN');
    fixture.detectChanges();
    expect(fixture.nativeElement.querySelector('#admin-btn')).not.toBeNull();
  });
});
