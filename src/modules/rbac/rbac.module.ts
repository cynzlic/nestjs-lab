import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RoleEntity } from './domain/entities/role.entity';
import { UserRoleEntity } from './domain/entities/user-role.entity';
import { RoleAssignmentService } from './application/services/role-assignment.service';

@Module({
  imports: [TypeOrmModule.forFeature([RoleEntity, UserRoleEntity])],
  providers: [RoleAssignmentService],
  exports: [RoleAssignmentService],
})
export class RbacModule {}
