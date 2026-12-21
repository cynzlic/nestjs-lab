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
import type { PermissionView } from '@/modules/rbac/application/services/rbac-admin.views';
import { PermissionAdminService } from '@/modules/rbac/application/services/permission-admin.service';
import {
  AdminActor,
  RbacAdminController,
} from './decorators/rbac-admin.decorator';
import { UuidParamPipe } from './pipes/uuid-param.pipe';
import { PermissionBodyDoc, PermissionDoc } from './schemas/rbac-admin.openapi';
import {
  permissionSchema,
  type PermissionRequestBody,
} from './schemas/rbac-admin.schema';

@Controller('admin/rbac/permissions')
@RbacAdminController()
export class PermissionsAdminController {
  constructor(private readonly permissions: PermissionAdminService) {}

  @Get()
  @Operation({ name: 'rbac.permissions.list', permission: 'rbac@manage' })
  @ApiOkResponse({ type: [PermissionDoc] })
  list(): Promise<PermissionView[]> {
    return this.permissions.list();
  }

  @Post()
  @Operation({
    name: 'rbac.permissions.create',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: PermissionBodyDoc })
  @ApiCreatedResponse({ type: PermissionDoc })
  create(
    @AdminActor() actor: RbacAdminActor,
    @Body(new JoiValidationPipe(permissionSchema)) body: PermissionRequestBody,
  ): Promise<PermissionView> {
    return this.permissions.create(actor, body);
  }

  @Put(':permissionId')
  @Operation({
    name: 'rbac.permissions.update',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: PermissionBodyDoc })
  @ApiOkResponse({ type: PermissionDoc })
  update(
    @AdminActor() actor: RbacAdminActor,
    @Param('permissionId', new UuidParamPipe('permissionId'))
    permissionId: string,
    @Body(new JoiValidationPipe(permissionSchema)) body: PermissionRequestBody,
  ): Promise<PermissionView> {
    return this.permissions.update(actor, permissionId, body);
  }

  @Delete(':permissionId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @Operation({
    name: 'rbac.permissions.delete',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiNoContentResponse()
  remove(
    @AdminActor() actor: RbacAdminActor,
    @Param('permissionId', new UuidParamPipe('permissionId'))
    permissionId: string,
  ): Promise<void> {
    return this.permissions.remove(actor, permissionId);
  }
}
