import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RoleEntity } from './domain/entities/role.entity';
import { UserRoleEntity } from './domain/entities/user-role.entity';
import { RoleAssignmentService } from './application/services/role-assignment.service';
import { RoleQueryService } from './application/services/role-query.service';
import { RolesGuard } from './presentation/http/roles.guard';

@Module({
  imports: [TypeOrmModule.forFeature([RoleEntity, UserRoleEntity])],
  providers: [RoleAssignmentService, RoleQueryService, RolesGuard],
  exports: [RoleAssignmentService, RoleQueryService, RolesGuard],
})
export class RbacModule {}
