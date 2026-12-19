import {
  Directive,
  Input,
  TemplateRef,
  ViewContainerRef,
  effect,
  inject,
  signal,
} from '@angular/core';
import { AuthService } from 'src/core/services/auth/auth.service';

@Directive({
  selector: '[appRole]',
  standalone: true,
})
export class RoleDirective {
  private readonly templateRef = inject(TemplateRef<unknown>);
  private readonly viewContainer = inject(ViewContainerRef);
  private readonly authService = inject(AuthService);

  private readonly allowedRolesSignal = signal<string[]>([]);
  private hasView = false;

  constructor() {
    effect(() => {
      const currentRole = this.authService.userRole();
      const allowed = this.allowedRolesSignal();
      const hasPermission = currentRole !== null && allowed.includes(currentRole);

      if (hasPermission && !this.hasView) {
        this.viewContainer.createEmbeddedView(this.templateRef);
        this.hasView = true;
      } else if (!hasPermission && this.hasView) {
        this.viewContainer.clear();
        this.hasView = false;
      }
    });
  }

  @Input() set appRole(allowedRoles: string[]) {
    this.allowedRolesSignal.set(allowedRoles ?? []);
  }
}
