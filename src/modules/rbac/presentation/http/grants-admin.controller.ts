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
import type { GrantView } from '@/modules/rbac/application/services/rbac-admin.views';
import { GrantAdminService } from '@/modules/rbac/application/services/grant-admin.service';
import {
  AdminActor,
  RbacAdminController,
} from './decorators/rbac-admin.decorator';
import { UuidParamPipe } from './pipes/uuid-param.pipe';
import {
  CreateGrantBodyDoc,
  GrantDoc,
  UpdateGrantBodyDoc,
} from './schemas/rbac-admin.openapi';
import {
  createGrantSchema,
  updateGrantSchema,
  type CreateGrantRequestBody,
  type UpdateGrantRequestBody,
} from './schemas/rbac-admin.schema';

@Controller('admin/rbac/grants')
@RbacAdminController()
export class GrantsAdminController {
  constructor(private readonly grants: GrantAdminService) {}

  @Get()
  @Operation({ name: 'rbac.grants.list', permission: 'rbac@manage' })
  @ApiOkResponse({ type: [GrantDoc] })
  list(): Promise<GrantView[]> {
    return this.grants.list();
  }

  @Post()
  @Operation({
    name: 'rbac.grants.create',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: CreateGrantBodyDoc })
  @ApiCreatedResponse({ type: GrantDoc })
  create(
    @AdminActor() actor: RbacAdminActor,
    @Body(new JoiValidationPipe(createGrantSchema))
    body: CreateGrantRequestBody,
  ): Promise<GrantView> {
    return this.grants.create(actor, body);
  }

  @Put(':grantId')
  @Operation({
    name: 'rbac.grants.update',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiBody({ type: UpdateGrantBodyDoc })
  @ApiOkResponse({ type: GrantDoc })
  update(
    @AdminActor() actor: RbacAdminActor,
    @Param('grantId', new UuidParamPipe('grantId')) grantId: string,
    @Body(new JoiValidationPipe(updateGrantSchema))
    body: UpdateGrantRequestBody,
  ): Promise<GrantView> {
    return this.grants.update(actor, grantId, body);
  }

  @Delete(':grantId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @Operation({
    name: 'rbac.grants.delete',
    permission: 'rbac@manage',
    critical: true,
  })
  @ApiNoContentResponse()
  remove(
    @AdminActor() actor: RbacAdminActor,
    @Param('grantId', new UuidParamPipe('grantId')) grantId: string,
  ): Promise<void> {
    return this.grants.remove(actor, grantId);
  }
}
