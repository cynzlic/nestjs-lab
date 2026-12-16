import { Injectable } from '@nestjs/common';
import type { RoleName } from '@/modules/rbac/domain/entities/role.entity';
import { RoleQueryService } from '@/modules/rbac/application/services/role-query.service';
import { InvalidSessionError } from '@auth/domain/errors/auth.errors';
import { isUserActive } from '@auth/domain/entities/user.entity';
import { UserLookupService } from './user-lookup.service';

export interface CurrentUserProfile {
  id: string;
  email: string;
  roles: RoleName[];
}

@Injectable()
export class CurrentUserService {
  constructor(
    private readonly users: UserLookupService,
    private readonly roles: RoleQueryService,
  ) {}

  async getProfile(userId: string): Promise<CurrentUserProfile> {
    const user = await this.users.findById(userId);
    if (!isUserActive(user)) {
      throw new InvalidSessionError();
    }
    return {
      id: user.id,
      email: user.email,
      roles: await this.roles.findRoleNames(user.id),
    };
  }
}
