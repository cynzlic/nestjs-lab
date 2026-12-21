import type { ArgumentsHost } from '@nestjs/common';
import { StreamableFile } from '@nestjs/common';
import type { ServerResponse } from 'http';
import { Readable } from 'stream';
import type { FastifyReply, FastifyRequest } from 'fastify';
import type { AuthorizationGrant } from '@/modules/authorization/application/services/request-authorization.service';
import { AuthorizationUnavailableError } from '@/modules/authorization/domain/errors/authorization.errors';
import type { UserProfileService } from '@/modules/users/application/services/user-profile.service';
import { PhotoStorageHealthService } from '@/modules/users/application/services/photo-storage-health.service';
import {
  UserNotFoundError,
  UsersRateLimitedError,
} from '@/modules/users/domain/errors/users.errors';
import { UsersExceptionFilter } from './filters/users-exception.filter';
import {
  UserIdFormatMiddleware,
  userIdSegmentOf,
} from './middleware/user-id-format.middleware';
import { PHOTO_RESPONSE_HEADERS, UsersController } from './users.controller';

const sessionGrant: AuthorizationGrant = {
  mode: 'session',
  requestId: 'req-1',
  operation: 'users.profile.read',
  critical: false,
  userId: 'actor',
  required: { permission: 'users', action: 'read' },
  policyVersion: '1',
};

describe('userIdSegmentOf', () => {
  it.each([
    ['/users/abc', 'abc'],
    ['/users/abc/photo', 'abc'],
    ['/users/abc?x=1', 'abc'],
    ['/users/a.b/photo/', 'a.b'],
    ['/users//photo', ''],
    ['/users/abc/other', null],
    ['/auth/login', null],
  ])('extracts %s', (url, expected) => {
    expect(userIdSegmentOf(url)).toBe(expected);
  });
});

describe('UserIdFormatMiddleware', () => {
  const middleware = new UserIdFormatMiddleware();

  const run = (url: string, originalUrl?: string) => {
    const next = jest.fn();
    const response = {
      statusCode: 200,
      setHeader: jest.fn(),
      end: jest.fn<void, [string]>(),
    };
    middleware.use(
      { url, originalUrl } as never,
      response as unknown as ServerResponse,
      next,
    );
    return { next, response };
  };

  it('passes valid ids through', () => {
    expect(run('/users/abc').next).toHaveBeenCalled();
    expect(run('/x', '/users/abc/photo').next).toHaveBeenCalled();
  });

  it('answers 400 for malformed ids without calling next', () => {
    const { next, response } = run('/users/a%2Eb');
    expect(next).not.toHaveBeenCalled();
    expect(response.statusCode).toBe(400);
    expect(response.setHeader).toHaveBeenCalledWith(
      'Cache-Control',
      'no-store',
    );
    expect(JSON.parse(response.end.mock.calls[0][0])).toEqual({
      code: 'invalid_user_id',
      message: 'The user identifier is malformed.',
    });
  });

  it('tolerates a missing url', () => {
    const next = jest.fn();
    middleware.use({} as never, {} as ServerResponse, next);
    expect(next).toHaveBeenCalled();
  });
});

describe('UsersExceptionFilter', () => {
  const reply = () => {
    const r = {
      headers: {} as Record<string, string>,
      status: 0,
      body: undefined as unknown,
      header(name: string, value: string) {
        r.headers[name] = value;
        return r;
      },
      code(status: number) {
        r.status = status;
        return r;
      },
      send(body: unknown) {
        r.body = body;
        return r;
      },
    };
    return r;
  };

  const hostFor = (r: ReturnType<typeof reply>) =>
    ({
      switchToHttp: () => ({ getResponse: () => r }),
    }) as unknown as ArgumentsHost;

  it('renders code and message only', () => {
    const r = reply();
    new UsersExceptionFilter().catch(new UserNotFoundError(), hostFor(r));
    expect(r.status).toBe(404);
    expect(r.body).toEqual({
      code: 'not_found',
      message: 'The requested resource was not found.',
    });
    expect(r.headers['Retry-After']).toBeUndefined();
  });

  it('sets Retry-After for 429', () => {
    const r = reply();
    new UsersExceptionFilter().catch(new UsersRateLimitedError(7), hostFor(r));
    expect(r.status).toBe(429);
    expect(r.headers['Retry-After']).toBe('7');
  });
});

describe('UsersController', () => {
  const getProfile = jest.fn();
  const getPhoto = jest.fn();
  const controller = new UsersController({
    getProfile,
    getPhoto,
  } as unknown as UserProfileService);
  const request = { id: 'req-1' } as FastifyRequest;

  beforeEach(() => {
    getProfile.mockReset();
    getPhoto.mockReset();
  });

  it('delegates profile reads with the verified actor id', async () => {
    getProfile.mockResolvedValue({ id: 'actor' });
    await controller.getProfile('actor', request, sessionGrant);
    expect(getProfile).toHaveBeenCalledWith(
      expect.objectContaining({
        requestId: 'req-1',
        actorUserId: 'actor',
        operation: 'users.profile.read',
        route: 'GET /users/:userId',
      }),
      'actor',
    );
  });

  it('fails closed for non-session grants', () => {
    expect(() =>
      controller.getProfile('actor', request, {
        mode: 'receipt',
        requestId: 'r',
        operation: 'x',
        critical: true,
        subjectId: 's',
      }),
    ).toThrow(AuthorizationUnavailableError);
  });

  it.each([Buffer.from('webp'), Readable.from(['webp'])])(
    'streams photos with protected headers',
    async (body) => {
      getPhoto.mockResolvedValue({ body });
      const headers = jest.fn();
      const file = await controller.getPhoto(
        'actor',
        { id: undefined } as unknown as FastifyRequest,
        sessionGrant,
        { headers } as unknown as FastifyReply,
      );
      expect(file).toBeInstanceOf(StreamableFile);
      expect(file.getHeaders().type).toBe('image/webp');
      expect(headers).toHaveBeenCalledWith(PHOTO_RESPONSE_HEADERS);
    },
  );
});

describe('PhotoStorageHealthService', () => {
  it('reports storage health and treats errors as unhealthy', async () => {
    const isHealthy = jest.fn().mockResolvedValueOnce(true);
    const service = new PhotoStorageHealthService({
      isHealthy,
      read: jest.fn(),
      delete: jest.fn(),
    });
    await expect(service.isHealthy()).resolves.toBe(true);
    isHealthy.mockRejectedValueOnce(new Error('down'));
    await expect(service.isHealthy()).resolves.toBe(false);
  });
});
