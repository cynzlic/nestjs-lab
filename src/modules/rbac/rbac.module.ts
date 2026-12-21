import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RoleEntity } from './domain/entities/role.entity';
import { UserRoleEntity } from './domain/entities/user-role.entity';
import { RolePermissionEntity } from './domain/entities/role-permission.entity';
import { RbacPolicyEntity } from './domain/entities/rbac-policy.entity';
import { RoleAssignmentService } from './application/services/role-assignment.service';
import { RoleQueryService } from './application/services/role-query.service';
import { RbacSnapshotService } from './application/services/rbac-snapshot.service';
import { RbacDecisionService } from './application/services/rbac-decision.service';
import { RBAC_POLICY_STORE_PORT } from './application/ports/rbac-policy-store.port';
import { TypeormRbacPolicyStore } from './infrastructure/persistence/typeorm-rbac-policy.store';
import { RolesGuard } from './presentation/http/roles.guard';

@Module({
  imports: [
    TypeOrmModule.forFeature([
      RoleEntity,
      UserRoleEntity,
      RolePermissionEntity,
      RbacPolicyEntity,
    ]),
  ],
  providers: [
    RoleAssignmentService,
    RoleQueryService,
    RbacSnapshotService,
    RbacDecisionService,
    { provide: RBAC_POLICY_STORE_PORT, useClass: TypeormRbacPolicyStore },
    RolesGuard,
  ],
  exports: [
    RoleAssignmentService,
    RoleQueryService,
    RbacDecisionService,
    RolesGuard,
  ],
})
export class RbacModule {}
