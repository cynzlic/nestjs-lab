import { Body, Controller, Get, Param, Put } from '@nestjs/common';
import { ApiBody, ApiOkResponse } from '@nestjs/swagger';
import { JoiValidationPipe } from '@auth/presentation/http/pipes/joi-validation.pipe';
import { Operation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import type { RbacAdminActor } from '@/modules/rbac/application/commands/rbac-admin.command';
import type { UserRolesView } from '@/modules/rbac/application/services/rbac-admin.views';
import { UserRoleAdminService } from '@/modules/rbac/application/services/user-role-admin.service';
import {
  AdminActor,
  RbacAdminController,
} from './decorators/rbac-admin.decorator';
import { UuidParamPipe } from './pipes/uuid-param.pipe';
import { UserRolesBodyDoc, UserRolesDoc } from './schemas/rbac-admin.openapi';
import {
  userRolesSchema,
  type UserRolesRequestBody,
} from './schemas/rbac-admin.schema';

@Controller('admin/rbac/users/:userId/roles')
@RbacAdminController()
export class UserRolesAdminController {
  constructor(private readonly userRoles: UserRoleAdminService) {}

  @Get()
  @Operation({ name: 'rbac.user_roles.read', permission: 'rbac@manage' })
  @ApiOkResponse({ type: UserRolesDoc })
  get(
    @Param('userId', new UuidParamPipe('userId')) userId: string,
  ): Promise<UserRolesView> {
    return this.userRoles.get(userId);
  }

  @Put()
  @Operation({
    name: 'rbac.user_roles.replace',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: UserRolesBodyDoc })
  @ApiOkResponse({ type: UserRolesDoc })
  replace(
    @AdminActor() actor: RbacAdminActor,
    @Param('userId', new UuidParamPipe('userId')) userId: string,
    @Body(new JoiValidationPipe(userRolesSchema)) body: UserRolesRequestBody,
  ): Promise<UserRolesView> {
    return this.userRoles.replace(actor, userId, body);
  }
}
