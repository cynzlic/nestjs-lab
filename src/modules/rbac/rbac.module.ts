import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RoleEntity } from './domain/entities/role.entity';
import { UserRoleEntity } from './domain/entities/user-role.entity';
import { RbacPolicyEntity } from './domain/entities/rbac-policy.entity';
import { PermissionEntity } from './domain/entities/permission.entity';
import { PermissionActionEntity } from './domain/entities/permission-action.entity';
import { RoleGrantEntity } from './domain/entities/role-grant.entity';
import { RoleGrantActionEntity } from './domain/entities/role-grant-action.entity';
import { RoleAssignmentService } from './application/services/role-assignment.service';
import { RoleQueryService } from './application/services/role-query.service';
import { RbacSnapshotService } from './application/services/rbac-snapshot.service';
import { RbacDecisionService } from './application/services/rbac-decision.service';
import { RbacHealthService } from './application/services/rbac-health.service';
import { RbacBootstrapService } from './application/services/rbac-bootstrap.service';
import { RbacMutationService } from './application/services/rbac-mutation.service';
import { RoleAdminService } from './application/services/role-admin.service';
import { PermissionAdminService } from './application/services/permission-admin.service';
import { GrantAdminService } from './application/services/grant-admin.service';
import { UserRoleAdminService } from './application/services/user-role-admin.service';
import { RBAC_POLICY_STORE_PORT } from './application/ports/rbac-policy-store.port';
import { RBAC_AUDIT_PORT } from './application/ports/rbac-audit.port';
import { TypeormRbacPolicyStore } from './infrastructure/persistence/typeorm-rbac-policy.store';
import { StructuredRbacAuditLogger } from './infrastructure/audit/structured-rbac-audit.logger';
import { RolesAdminController } from './presentation/http/roles-admin.controller';
import { PermissionsAdminController } from './presentation/http/permissions-admin.controller';
import { GrantsAdminController } from './presentation/http/grants-admin.controller';
import { UserRolesAdminController } from './presentation/http/user-roles-admin.controller';
import { RbacAdminExceptionFilter } from './presentation/http/filters/rbac-admin-exception.filter';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      RoleEntity,
      UserRoleEntity,
      RbacPolicyEntity,
      PermissionEntity,
      PermissionActionEntity,
      RoleGrantEntity,
      RoleGrantActionEntity,
    ]),
  ],
  controllers: [
    RolesAdminController,
    PermissionsAdminController,
    GrantsAdminController,
    UserRolesAdminController,
  ],
  providers: [
    RoleAssignmentService,
    RoleQueryService,
    RbacSnapshotService,
    RbacDecisionService,
    RbacHealthService,
    RbacBootstrapService,
    RbacMutationService,
    RoleAdminService,
    PermissionAdminService,
    GrantAdminService,
    UserRoleAdminService,
    RbacAdminExceptionFilter,
    { provide: RBAC_POLICY_STORE_PORT, useClass: TypeormRbacPolicyStore },
    { provide: RBAC_AUDIT_PORT, useClass: StructuredRbacAuditLogger },
  ],
  exports: [
    RoleAssignmentService,
    RoleQueryService,
    RbacDecisionService,
    RbacHealthService,
  ],
})
export class RbacModule {}
