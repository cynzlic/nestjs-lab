import {
  Controller,
  Get,
  Header,
  Param,
  Req,
  Res,
  StreamableFile,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiParam,
  ApiProduces,
  ApiServiceUnavailableResponse,
  ApiTags,
  ApiTooManyRequestsResponse,
} from '@nestjs/swagger';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import { Grant } from '@/modules/authorization/presentation/http/decorators/authorization-grant.decorator';
import { Operation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import type { UserReadContext } from '@/modules/users/application/services/user-read-access.service';
import { UserProfileService } from '@/modules/users/application/services/user-profile.service';
import { USER_ID_MAX_LENGTH } from '@/modules/users/domain/policies/user-id.policy';
import {
  USERS_OPERATIONS,
  type UsersOperation,
} from '@/modules/users/domain/policies/user-read.policy';
import type { PublicUserProfile } from '@/modules/users/domain/policies/user-profile.policy';
import {
  USERS_ERROR_SCHEMA,
  UserProfileResponse,
} from './schemas/user-profile.response';

export const USERS_ROUTES = {
  PROFILE: 'GET /users/:userId',
  PHOTO: 'GET /users/:userId/photo',
} as const;

export const PHOTO_RESPONSE_HEADERS = {
  'Content-Type': 'image/webp',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'private, max-age=300',
} as const;

const USER_ID_PARAM = ApiParam({
  name: 'userId',
  schema: {
    type: 'string',
    pattern: '^[A-Za-z0-9_-]+$',
    minLength: 1,
    maxLength: USER_ID_MAX_LENGTH,
  },
});

function readContext(
  request: FastifyRequest,
  grant: AuthorizationGrant,
  operation: UsersOperation,
  route: string,
): UserReadContext {
  if (grant.mode !== 'session') {
    throw new AuthorizationUnavailableError(
      AUTHORIZATION_DEPENDENCIES.ROUTE_CONFIG,
    );
  }
  return {
    requestId: String(request.id ?? ''),
    actorUserId: grant.userId,
    operation,
    route,
    startedAt: Date.now(),
  };
}

@ApiTags('users')
@ApiBadRequestResponse({
  description: 'invalid_user_id',
  schema: USERS_ERROR_SCHEMA,
})
@ApiNotFoundResponse({ description: 'not_found', schema: USERS_ERROR_SCHEMA })
@ApiTooManyRequestsResponse({
  description: 'rate_limited (Retry-After header set)',
  schema: USERS_ERROR_SCHEMA,
})
@Controller('users')
export class UsersController {
  constructor(private readonly profiles: UserProfileService) {}

  @ApiServiceUnavailableResponse({
    description: 'authorization_unavailable | service_unavailable',
    schema: USERS_ERROR_SCHEMA,
  })
  @Get(':userId')
  @Operation({
    name: USERS_OPERATIONS.PROFILE_READ,
    permission: 'users@read',
  })
  @USER_ID_PARAM
  @Header('Cache-Control', 'no-store')
  @ApiOkResponse({ type: UserProfileResponse })
  getProfile(
    @Param('userId') userId: string,
    @Req() request: FastifyRequest,
    @Grant() grant: AuthorizationGrant,
  ): Promise<PublicUserProfile> {
    return this.profiles.getProfile(
      readContext(
        request,
        grant,
        USERS_OPERATIONS.PROFILE_READ,
        USERS_ROUTES.PROFILE,
      ),
      userId,
    );
  }

  @ApiServiceUnavailableResponse({
    description:
      'authorization_unavailable | service_unavailable (storage unavailable or photo object missing)',
    schema: USERS_ERROR_SCHEMA,
  })
  @Get(':userId/photo')
  @Operation({ name: USERS_OPERATIONS.PHOTO_READ, permission: 'users@read' })
  @USER_ID_PARAM
  @ApiProduces('image/webp')
  @ApiOkResponse({
    description: 'Normalized WebP image bytes.',
    content: { 'image/webp': { schema: { type: 'string', format: 'binary' } } },
  })
  async getPhoto(
    @Param('userId') userId: string,
    @Req() request: FastifyRequest,
    @Grant() grant: AuthorizationGrant,
    @Res({ passthrough: true }) reply: FastifyReply,
  ): Promise<StreamableFile> {
    const photo = await this.profiles.getPhoto(
      readContext(
        request,
        grant,
        USERS_OPERATIONS.PHOTO_READ,
        USERS_ROUTES.PHOTO,
      ),
      userId,
    );
    void reply.headers(PHOTO_RESPONSE_HEADERS);
    const options = { type: PHOTO_RESPONSE_HEADERS['Content-Type'] };
    return Buffer.isBuffer(photo.body)
      ? new StreamableFile(photo.body, options)
      : new StreamableFile(photo.body, options);
  }
}
