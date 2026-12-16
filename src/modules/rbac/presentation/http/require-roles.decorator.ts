import { SetMetadata } from '@nestjs/common';
import type { RoleName } from '@/modules/rbac/domain/entities/role.entity';

export const REQUIRED_ROLES_KEY = 'rbac:required-roles';

export const RequireRoles = (...roles: RoleName[]) =>
  SetMetadata(REQUIRED_ROLES_KEY, roles);
