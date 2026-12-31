import { Module } from '@nestjs/common';
import { TypeOrmModule } from '@nestjs/typeorm';
import { RoleEntity } from './role.entity';
import { UserRoleEntity } from './user-role.entity';
import { RolesService } from './roles.service';
import { RolesGuard } from './roles.guard';

@Module({
  imports: [TypeOrmModule.forFeature([RoleEntity, UserRoleEntity])],
  providers: [RolesService, RolesGuard],
  exports: [RolesService, RolesGuard],
})
export class RbacModule {}
