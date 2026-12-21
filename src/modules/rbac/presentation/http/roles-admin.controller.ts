import {
  Body,
  Controller,
  Delete,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  Post,
  Put,
} from '@nestjs/common';
import {
  ApiBody,
  ApiCreatedResponse,
  ApiNoContentResponse,
  ApiOkResponse,
} from '@nestjs/swagger';
import { JoiValidationPipe } from '@auth/presentation/http/pipes/joi-validation.pipe';
import { Operation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import type { RbacAdminActor } from '@/modules/rbac/application/commands/rbac-admin.command';
import type { RoleView } from '@/modules/rbac/application/services/rbac-admin.views';
import { RoleAdminService } from '@/modules/rbac/application/services/role-admin.service';
import {
  AdminActor,
  RbacAdminController,
} from './decorators/rbac-admin.decorator';
import { UuidParamPipe } from './pipes/uuid-param.pipe';
import { RoleBodyDoc, RoleDoc } from './schemas/rbac-admin.openapi';
import { roleSchema, type RoleRequestBody } from './schemas/rbac-admin.schema';

@Controller('admin/rbac/roles')
@RbacAdminController()
export class RolesAdminController {
  constructor(private readonly roles: RoleAdminService) {}

  @Get()
  @Operation({ name: 'rbac.roles.list', permission: 'rbac@manage' })
  @ApiOkResponse({ type: [RoleDoc] })
  list(): Promise<RoleView[]> {
    return this.roles.list();
  }

  @Post()
  @Operation({
    name: 'rbac.roles.create',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: RoleBodyDoc })
  @ApiCreatedResponse({ type: RoleDoc })
  create(
    @AdminActor() actor: RbacAdminActor,
    @Body(new JoiValidationPipe(roleSchema)) body: RoleRequestBody,
  ): Promise<RoleView> {
    return this.roles.create(actor, body);
  }

  @Put(':roleId')
  @Operation({
    name: 'rbac.roles.update',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: RoleBodyDoc })
  @ApiOkResponse({ type: RoleDoc })
  update(
    @AdminActor() actor: RbacAdminActor,
    @Param('roleId', new UuidParamPipe('roleId')) roleId: string,
    @Body(new JoiValidationPipe(roleSchema)) body: RoleRequestBody,
  ): Promise<RoleView> {
    return this.roles.update(actor, roleId, body);
  }

  @Delete(':roleId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @Operation({
    name: 'rbac.roles.delete',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiNoContentResponse()
  remove(
    @AdminActor() actor: RbacAdminActor,
    @Param('roleId', new UuidParamPipe('roleId')) roleId: string,
  ): Promise<void> {
    return this.roles.remove(actor, roleId);
  }
}
