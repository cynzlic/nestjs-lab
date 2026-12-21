import {
  BadRequestException,
  NotFoundException,
  type ArgumentsHost,
} from '@nestjs/common';
import { QueryFailedError } from 'typeorm';
import {
  CsrfRejectedError,
  InvalidSessionError,
} from '@auth/domain/errors/auth.errors';
import { JoiValidationPipe } from '@auth/presentation/http/pipes/joi-validation.pipe';
import {
  AUTHORIZATION_DEPENDENCIES,
  AuthorizationUnavailableError,
  PermissionDeniedError,
} from '@/modules/authorization/domain/errors/authorization.errors';
import type { AuthorizationRequest } from '@/modules/authorization/presentation/http/guards/authorization.guard';
import type { GrantAdminService } from '@/modules/rbac/application/services/grant-admin.service';
import type { PermissionAdminService } from '@/modules/rbac/application/services/permission-admin.service';
import type { RoleAdminService } from '@/modules/rbac/application/services/role-admin.service';
import type { UserRoleAdminService } from '@/modules/rbac/application/services/user-role-admin.service';
import {
  RbacConflictError,
  RbacNotFoundError,
  RbacPolicyUnavailableError,
  RbacValidationError,
} from '@/modules/rbac/domain/errors/rbac.errors';
import { actorFromRequest } from './decorators/rbac-admin.decorator';
import { RbacAdminExceptionFilter } from './filters/rbac-admin-exception.filter';
import { GrantsAdminController } from './grants-admin.controller';
import { PermissionsAdminController } from './permissions-admin.controller';
import { UuidParamPipe } from './pipes/uuid-param.pipe';
import { RolesAdminController } from './roles-admin.controller';
import {
  createGrantSchema,
  permissionSchema,
  roleSchema,
  updateGrantSchema,
  userRolesSchema,
} from './schemas/rbac-admin.schema';
import { UserRolesAdminController } from './user-roles-admin.controller';

const ID = '0b6c6f2e-8a51-4a4f-9d55-3f1c2b7a9e10';
const ACTOR = { actorUserId: ID, operation: 'rbac.x', requestId: 'r1' };

function service() {
  return {
    list: jest.fn(() => Promise.resolve([])),
    create: jest.fn(() => Promise.resolve({})),
    update: jest.fn(() => Promise.resolve({})),
    remove: jest.fn(() => Promise.resolve()),
    get: jest.fn(() => Promise.resolve({})),
    replace: jest.fn(() => Promise.resolve({})),
  };
}

function hostFor(request: Partial<AuthorizationRequest>) {
  const reply = {
    header: jest.fn().mockReturnThis(),
    code: jest.fn().mockReturnThis(),
    send: jest.fn().mockReturnThis(),
  };
  const host = {
    switchToHttp: () => ({
      getRequest: () => request,
      getResponse: () => reply,
    }),
  } as unknown as ArgumentsHost;
  return { host, reply };
}

describe('RBAC admin presentation', () => {
  it('delegates every controller route to its service', async () => {
    const roles = service();
    const rolesController = new RolesAdminController(
      roles as unknown as RoleAdminService,
    );
    await rolesController.list();
    await rolesController.create(ACTOR, { name: 'a' });
    await rolesController.update(ACTOR, ID, { name: 'a' });
    await rolesController.remove(ACTOR, ID);
    expect(roles.update).toHaveBeenCalledWith(ACTOR, ID, { name: 'a' });

    const permissions = service();
    const permissionsController = new PermissionsAdminController(
      permissions as unknown as PermissionAdminService,
    );
    const body = { name: 'a', actions: ['read'] };
    await permissionsController.list();
    await permissionsController.create(ACTOR, body);
    await permissionsController.update(ACTOR, ID, body);
    await permissionsController.remove(ACTOR, ID);
    expect(permissions.remove).toHaveBeenCalledWith(ACTOR, ID);

    const grants = service();
    const grantsController = new GrantsAdminController(
      grants as unknown as GrantAdminService,
    );
    await grantsController.list();
    await grantsController.create(ACTOR, { roleId: ID, permissionId: ID });
    await grantsController.update(ACTOR, ID, { actions: [] });
    await grantsController.remove(ACTOR, ID);
    expect(grants.create).toHaveBeenCalled();

    const userRoles = service();
    const userRolesController = new UserRolesAdminController(
      userRoles as unknown as UserRoleAdminService,
    );
    await userRolesController.get(ID);
    await userRolesController.replace(ACTOR, ID, { roleIds: [] });
    expect(userRoles.replace).toHaveBeenCalledWith(ACTOR, ID, { roleIds: [] });
  });

  it('validates uuid path params', () => {
    const pipe = new UuidParamPipe('roleId');
    expect(pipe.transform(ID.toUpperCase())).toBe(ID);
    expect(() => pipe.transform('nope')).toThrow(BadRequestException);
    expect(() => pipe.transform(42)).toThrow(BadRequestException);
  });

  it('normalizes request bodies with Joi', () => {
    expect(
      new JoiValidationPipe(roleSchema).transform({
        name: ' Editor ',
        description: ' x ',
        roles: ['admin'],
      }),
    ).toEqual({ name: 'editor', description: 'x' });
    expect(() =>
      new JoiValidationPipe(permissionSchema).transform({
        name: 'docs',
        actions: ['Read', 'read'],
      }),
    ).toThrow(BadRequestException);
    expect(() =>
      new JoiValidationPipe(permissionSchema).transform({
        name: 'docs',
        actions: [],
      }),
    ).toThrow(BadRequestException);
    expect(
      new JoiValidationPipe(createGrantSchema).transform({
        roleId: ID,
        permissionId: ID,
      }),
    ).toEqual({ roleId: ID, permissionId: ID });
    expect(() =>
      new JoiValidationPipe(updateGrantSchema).transform({}),
    ).toThrow(BadRequestException);
    for (const lax of [
      `{${ID}}`,
      ID.replace(/-/g, ''),
      `urn:uuid:${ID}`,
      `(${ID})`,
    ]) {
      expect(() =>
        new JoiValidationPipe(userRolesSchema).transform({ roleIds: [lax] }),
      ).toThrow(BadRequestException);
      expect(() =>
        new JoiValidationPipe(createGrantSchema).transform({
          roleId: lax,
          permissionId: ID,
        }),
      ).toThrow(BadRequestException);
    }
    expect(() =>
      new JoiValidationPipe(userRolesSchema).transform({
        roleIds: [ID, ID.toUpperCase()],
      }),
    ).toThrow(BadRequestException);
    expect(
      new JoiValidationPipe(userRolesSchema).transform({
        roleIds: [ID.toUpperCase()],
      }),
    ).toEqual({ roleIds: [ID] });
    expect(
      new JoiValidationPipe(updateGrantSchema).transform({ actions: [] }),
    ).toEqual({ actions: [] });
    expect(
      new JoiValidationPipe(userRolesSchema).transform({ roleIds: [] }),
    ).toEqual({ roleIds: [] });
    expect(() =>
      new JoiValidationPipe(userRolesSchema).transform({ roleIds: [ID, ID] }),
    ).toThrow(BadRequestException);
  });

  it('builds the admin actor from the session grant only', () => {
    const request = {
      authorization: {
        mode: 'session',
        userId: ID,
        operation: 'rbac.x',
        requestId: 'r1',
        critical: true,
        required: { permission: 'rbac', action: 'manage' },
        policyVersion: '1',
      },
    } as unknown as AuthorizationRequest;
    expect(actorFromRequest(request)).toEqual(ACTOR);
    expect(() =>
      actorFromRequest({
        authorization: {
          mode: 'receipt',
          subjectId: ID,
          operation: 'x',
          requestId: 'r',
          critical: false,
        },
      } as unknown as AuthorizationRequest),
    ).toThrow(AuthorizationUnavailableError);
  });

  describe('exception filter', () => {
    const audit = { record: jest.fn() };
    const filter = new RbacAdminExceptionFilter(audit);
    const request = {
      id: 'req-1',
      method: 'PUT',
      routeOptions: { url: '/admin/rbac/roles/:roleId' },
      auth: { userId: ID },
    } as unknown as AuthorizationRequest;

    beforeEach(() => audit.record.mockClear());

    it.each([
      [new RbacValidationError('name'), 400, 'VALIDATION_FAILED'],
      [new RbacNotFoundError('role'), 404, 'not_found'],
      [new RbacConflictError('last_admin'), 409, 'last_admin'],
      [new RbacPolicyUnavailableError('x'), 503, 'authorization_unavailable'],
    ])('maps %p to %p and audits the rejection', (error, status, code) => {
      const { host, reply } = hostFor(request);
      filter.catch(error, host);
      expect(reply.code).toHaveBeenCalledWith(status);
      expect(reply.send).toHaveBeenCalledWith(
        expect.objectContaining({ code }),
      );
      expect(audit.record).toHaveBeenCalledWith('rbac.admin.rejected', {
        requestId: 'req-1',
        actorUserId: ID,
        operation: undefined,
        method: 'PUT',
        route: '/admin/rbac/roles/:roleId',
        status,
        code,
      });
    });

    it('renders unexpected errors as audited 500s without internals', () => {
      const { host, reply } = hostFor(request);
      filter.catch(new Error('SELECT secret FROM table'), host);
      expect(reply.code).toHaveBeenCalledWith(500);
      expect(reply.send).toHaveBeenCalledWith({
        code: 'internal_error',
        message: 'An unexpected error occurred.',
      });
      expect(audit.record).toHaveBeenCalledWith(
        'rbac.admin.rejected',
        expect.objectContaining({ status: 500, code: 'internal_error' }),
      );
      filter.catch('not an error', host);
      expect(reply.code).toHaveBeenLastCalledWith(500);
    });

    it('renders database outages and invalid SQL input without internals', () => {
      const { host, reply } = hostFor(request);
      filter.catch(new Error('Connection terminated unexpectedly'), host);
      expect(reply.code).toHaveBeenLastCalledWith(503);
      expect(reply.send).toHaveBeenLastCalledWith(
        expect.objectContaining({ code: 'service_unavailable' }),
      );
      filter.catch(
        new QueryFailedError('SELECT', [], {
          code: '22P02',
        } as unknown as Error),
        host,
      );
      expect(reply.code).toHaveBeenLastCalledWith(400);
    });

    it('renders other HTTP exceptions with their own status', () => {
      const { host, reply } = hostFor(request);
      filter.catch(new NotFoundException(), host);
      expect(reply.code).toHaveBeenLastCalledWith(404);
      expect(audit.record).toHaveBeenLastCalledWith(
        'rbac.admin.rejected',
        expect.objectContaining({ status: 404, code: 'http_404' }),
      );
    });

    it('passes validation responses through', () => {
      const { host, reply } = hostFor(request);
      filter.catch(
        new BadRequestException({ code: 'VALIDATION_FAILED' }),
        host,
      );
      expect(reply.send).toHaveBeenCalledWith({ code: 'VALIDATION_FAILED' });
      filter.catch(new BadRequestException('plain'), host);
      expect(audit.record).toHaveBeenLastCalledWith(
        'rbac.admin.rejected',
        expect.objectContaining({ code: 'bad_request' }),
      );
    });

    it.each([
      [new PermissionDeniedError(), 403],
      [
        new AuthorizationUnavailableError(
          AUTHORIZATION_DEPENDENCIES.RBAC_POLICY,
        ),
        503,
      ],
      [new InvalidSessionError(), 401],
      [new CsrfRejectedError(), 403],
    ])('renders access errors like the global filter (%p)', (error, status) => {
      const { host, reply } = hostFor({ id: 'r' } as AuthorizationRequest);
      filter.catch(error, host);
      expect(reply.code).toHaveBeenCalledWith(status);
      expect(audit.record).toHaveBeenCalledWith(
        'rbac.admin.rejected',
        expect.objectContaining({ status }),
      );
    });
  });
});
