import { signal } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { of } from 'rxjs';
import { AuthService } from 'src/core/services/auth/auth.service';
import { AccessComponent } from './access.component';

describe('AccessComponent', () => {
  let fixture: ComponentFixture<AccessComponent>;
  let roleSignal: ReturnType<typeof signal<string | null>>;

  beforeEach(async () => {
    roleSignal = signal<string | null>('USER');
    await TestBed.configureTestingModule({
      imports: [AccessComponent],
      providers: [
        {
          provide: AuthService,
          useValue: {
            user: () => of([{ id: 1, username: 'alice', role: 'USER' }]),
            userRole: roleSignal.asReadonly(),
          },
        },
      ],
    }).compileComponents();

    fixture = TestBed.createComponent(AccessComponent);
    fixture.detectChanges();
  });

  it('renders username column and role-gated action buttons', () => {
    const text = (fixture.nativeElement as HTMLElement).textContent ?? '';
    expect(text).toContain('alice');
    expect(text).toContain('USER');
    expect(text).not.toContain('ADMIN');

    roleSignal.set('ADMIN');
    fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('ADMIN');
  });
});
