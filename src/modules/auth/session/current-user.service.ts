import { Injectable } from '@nestjs/common';
import { RolesService, type RoleName } from '@/modules/rbac';
import { InvalidSessionError } from '@auth/shared/auth.errors';
import { isUserActive } from '@/modules/users';
import { UserLookupService } from '@auth/shared/user-lookup.service';
import { AuthAuditLogger } from '@auth/shared/auth-audit.logger';
import { guardDatabase } from '@auth/shared/database-transaction';

export interface CurrentUserProfile {
  id: string;
  email: string;
  roles: RoleName[];
}

@Injectable()
export class CurrentUserService {
  constructor(
    private readonly users: UserLookupService,
    private readonly roles: RolesService,
    private readonly audit: AuthAuditLogger,
  ) {}

  async getProfile(userId: string): Promise<CurrentUserProfile> {
    const user = await this.users.findAccountById(userId);
    if (!isUserActive(user)) {
      throw new InvalidSessionError();
    }
    return {
      id: user.id,
      email: user.email,
      roles: await guardDatabase(
        () => this.roles.findRoleNames(user.id),
        this.audit,
      ),
    };
  }
}
