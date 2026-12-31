import { SetMetadata } from '@nestjs/common';
import type { RoleName } from './rbac.contracts';

export const REQUIRED_ROLES_KEY = 'rbac:required-roles';

export const RequireRoles = (...roles: RoleName[]) =>
  SetMetadata(REQUIRED_ROLES_KEY, roles);
