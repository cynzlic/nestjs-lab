export { RbacModule } from './rbac.module';
export { RolesService } from './roles.service';
export { RolesGuard } from './roles.guard';
export { RequireRoles } from './require-roles.decorator';
export {
  DEFAULT_ROLE,
  ROLES,
  type RbacPrincipal,
  type RbacPrincipalRequest,
  type RoleName,
} from './rbac.contracts';
export { RolesUnavailableError } from './rbac.errors';
