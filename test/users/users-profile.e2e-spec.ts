import { randomUUID } from 'crypto';
import { Readable } from 'stream';
import { sign } from 'jsonwebtoken';
import type { Response } from 'light-my-request';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import {
  FASTIFY_MAX_PARAM_LENGTH,
  FASTIFY_SERVER_OPTIONS,
} from '@/core/http/fastify.options';
import { createOpenApiDocument } from '@/core/openapi/openapi.document';
import { RbacDecisionService } from '@/modules/rbac/application/services/rbac-decision.service';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import {
  PHOTO_STORAGE_PORT,
  type PhotoReadResult,
  type PhotoStoragePort,
} from '@/modules/users/application/ports/photo-storage.port';
import {
  USER_PROFILE_READER_PORT,
  type UserProfileReaderPort,
} from '@/modules/users/application/ports/user-profile-reader.port';
import { PhotoStorageHealthService } from '@/modules/users/application/services/photo-storage-health.service';
import { USER_ID_MAX_LENGTH } from '@/modules/users/domain/policies/user-id.policy';
import { UsersModule } from '@/modules/users/users.module';
import {
  type AuthHttpHarness,
  PASSWORD,
  cookieValue,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

const BASE_URL = 'https://api.example.test';
const PHOTO_BYTES = Buffer.concat([
  Buffer.from('RIFF'),
  Buffer.from([0x24, 0, 0, 0]),
  Buffer.from('WEBPVP8 secret-pixels'),
]);
const ACTOR_EMAIL = 'alice.actor@example.com';
const ACTOR_NAME = 'Alice Actorname';
const TARGET_EMAIL = 'bob.target@example.com';
const TARGET_NAME = 'Bobby Targetname';
const PHOTO_KEY = 'photos/internal-bucket-key-7f3a.webp';

type StorageMode =
  | 'normal'
  | 'unavailable'
  | 'throws'
  | 'stream'
  | 'fail-before-first-byte'
  | 'fail-after-first-byte';

const STREAM_FAILURE =
  'ECONNRESET reading photos/internal-bucket-key from 10.0.0.5';

function failingStream(chunks: Buffer[]): Readable {
  let index = 0;
  return new Readable({
    read() {
      if (index < chunks.length) {
        this.push(chunks[index]);
        index += 1;
        return;
      }
      this.destroy(new Error(STREAM_FAILURE));
    },
  });
}

class FakePhotoStorage implements PhotoStoragePort {
  readonly objects = new Map<string, Buffer>();
  mode: StorageMode = 'normal';
  healthy = true;
  readonly reads: string[] = [];

  read(key: string): Promise<PhotoReadResult> {
    this.reads.push(key);
    if (this.mode === 'throws') {
      return Promise.reject(new Error(`s3 failure for ${key}`));
    }
    if (this.mode === 'unavailable') {
      return Promise.resolve({ status: 'unavailable' });
    }
    const body = this.objects.get(key);
    if (body === undefined) {
      return Promise.resolve({ status: 'not_found' });
    }
    return Promise.resolve({ status: 'found', body: this.bodyFor(body) });
  }

  private bodyFor(body: Buffer): Readable | Buffer {
    if (this.mode === 'stream') {
      return Readable.from([body]);
    }
    if (this.mode === 'fail-before-first-byte') {
      return failingStream([]);
    }
    if (this.mode === 'fail-after-first-byte') {
      return failingStream([body.subarray(0, 4)]);
    }
    return body;
  }

  delete(): Promise<{ status: 'deleted' }> {
    return Promise.resolve({ status: 'deleted' });
  }

  isHealthy(): Promise<boolean> {
    return Promise.resolve(this.healthy);
  }
}

describe('GET /users/{userId} and /users/{userId}/photo (integration)', () => {
  let h: AuthHttpHarness;
  let storage: FakePhotoStorage;
  let granted: Set<string>;
  let rbacDown: boolean;
  let rbacCalls: string[];
  let reader: UserProfileReaderPort;
  let actorId: string;
  let access: string;

  const rbac = {
    decide: ({
      userId,
      permission,
      action,
    }: {
      userId: string;
      permission: string;
      action: string;
    }) => {
      rbacCalls.push(`${permission}@${action}`);
      if (rbacDown) {
        return Promise.reject(new RbacPolicyUnavailableError('test_outage'));
      }
      return Promise.resolve({
        allowed: granted.has(`${userId}|${permission}@${action}`),
        policyVersion: '7',
      });
    },
  };

  const grant = (userId: string, permissionAction: string) =>
    granted.add(`${userId}|${permissionAction}`);

  const forge = (sub: string) => {
    const now = Math.floor(Date.now() / 1000);
    return sign(
      {
        sub,
        iss: TEST_AUTH_ENV.JWT_ISSUER,
        aud: TEST_AUTH_ENV.JWT_AUDIENCE,
        iat: now,
        exp: now + 900,
        token_use: 'access',
      },
      TEST_AUTH_ENV.JWT_ACCESS_SECRET,
      { algorithm: 'HS256' },
    );
  };

  const seedTarget = (
    status: UserStatus = USER_STATUSES.ACTIVE,
    photoKey: string | null = PHOTO_KEY,
    email: string = TARGET_EMAIL,
  ): string => {
    const id = randomUUID();
    h.db.seed(UserEntity, [
      Object.assign(new UserEntity(), {
        id,
        email,
        passwordHash: 'argon2-hash-never-returned',
        status,
        displayName: TARGET_NAME,
        photoKey,
        createdAt: new Date('2026-01-02T03:04:05.000Z'),
        updatedAt: new Date('2026-02-03T04:05:06.000Z'),
      }),
    ]);
    return id;
  };

  const get = (url: string, token: string | null = access) =>
    h.get(url, { cookies: token === null ? {} : { access_token: token } });

  const auditEvents = () =>
    h.logs.lines
      .filter((line) => line.startsWith('{"event"'))
      .map((line) => JSON.parse(line) as Record<string, unknown>);

  const usersEvents = (event: string) =>
    auditEvents().filter((line) => line.event === event);

  const expectError = (res: Response, status: number, code: string) => {
    expect(res.statusCode).toBe(status);
    const body = res.json<Record<string, unknown>>();
    expect(Object.keys(body).sort()).toEqual(['code', 'message']);
    expect(body.code).toBe(code);
    for (const leak of [PHOTO_KEY, 'photos/', 'bucket', TARGET_EMAIL]) {
      expect(res.body).not.toContain(leak);
    }
  };

  beforeEach(async () => {
    storage = new FakePhotoStorage();
    storage.objects.set(PHOTO_KEY, PHOTO_BYTES);
    granted = new Set();
    rbacDown = false;
    rbacCalls = [];
    h = await createAuthHttpHarness(
      { PUBLIC_API_BASE_URL: BASE_URL, PHOTO_MAX_BYTES: '1024' },
      {
        imports: [UsersModule],
        fastify: FASTIFY_SERVER_OPTIONS,
        providerOverrides: [
          [RbacDecisionService, rbac],
          [PHOTO_STORAGE_PORT, storage],
        ],
      },
    );
    reader = h.app.get<UserProfileReaderPort>(USER_PROFILE_READER_PORT);
    actorId = await h.seedUser(ACTOR_EMAIL, USER_STATUSES.ACTIVE, false);
    await h.db.getRepository(UserEntity).update(
      { id: actorId },
      {
        displayName: ACTOR_NAME,
        photoKey: PHOTO_KEY,
        updatedAt: new Date('2026-03-04T05:06:07.000Z'),
      },
    );
    const login = await h.post('/auth/login', {
      body: { email: ACTOR_EMAIL, password: PASSWORD },
    });
    expect(login.statusCode).toBe(204);
    access = cookieValue(login, 'access_token') ?? '';
    grant(actorId, 'users@read');
    h.logs.lines.length = 0;
  });

  afterEach(async () => {
    await h.close();
  });

  describe('step 1: userId format is validated before authentication', () => {
    it.each([
      ['dot', 'bad.id'],
      ['percent-encoded', '%41bc'],
      ['unicode', 'caf%C3%A9'],
      ['space', 'a%20b'],
      ['too long', 'a'.repeat(USER_ID_MAX_LENGTH + 1)],
    ])('rejects a %s id with 400 even without a cookie', async (_l, id) => {
      for (const suffix of ['', '/photo']) {
        const res = await get(`/users/${id}${suffix}`, null);
        expectError(res, 400, 'invalid_user_id');
      }
      expect(rbacCalls).toEqual([]);
      expect(storage.reads).toEqual([]);
    });

    it('rejects ids beyond the router limit before authentication', async () => {
      const id = 'a'.repeat(FASTIFY_MAX_PARAM_LENGTH + 1);
      const res = await get(`/users/${id}`, null);
      expect(res.statusCode).toBe(414);
      expect(rbacCalls).toEqual([]);
    });

    it.each(['', '/photo'])(
      'rejects a malformed id on HEAD%s with 400 before authentication',
      async (suffix) => {
        const res = await h.request('HEAD', `/users/bad.id${suffix}`, {});
        expect(res.statusCode).toBe(400);
        expect(rbacCalls).toEqual([]);
        expect(storage.reads).toEqual([]);
      },
    );

    it('requires authentication for HEAD with a valid id', async () => {
      const res = await h.request('HEAD', `/users/${actorId}/photo`, {});
      expect(res.statusCode).toBe(401);
      expect(storage.reads).toEqual([]);
    });

    it('accepts a 128-character id and proceeds to authentication', async () => {
      const res = await get(`/users/${'a'.repeat(USER_ID_MAX_LENGTH)}`, null);
      expectError(res, 401, 'invalid_session');
    });
  });

  describe('step 2: only active callers authenticate', () => {
    it('returns 401 without a cookie and never consults RBAC', async () => {
      const spy = jest.spyOn(reader, 'findProfile');
      const res = await get(`/users/${actorId}`, null);
      expectError(res, 401, 'invalid_session');
      expect(rbacCalls).toEqual([]);
      expect(spy).not.toHaveBeenCalled();
    });

    it.each([
      USER_STATUSES.PENDING,
      USER_STATUSES.BLOCKED,
      USER_STATUSES.DELETING,
      USER_STATUSES.DELETED,
    ])('returns 401 for a %s caller', async (status) => {
      const callerId = seedTarget(status, null, `${status}@example.com`);
      grant(callerId, 'users@read');
      for (const suffix of ['', '/photo']) {
        const res = await get(`/users/${callerId}${suffix}`, forge(callerId));
        expectError(res, 401, 'invalid_session');
      }
      expect(rbacCalls).toEqual([]);
    });
  });

  describe('step 3: users@read is required before any lookup', () => {
    it.each(['', '/photo'])(
      'returns 403 for a non-existent target without querying it (%s)',
      async (suffix) => {
        granted.clear();
        const profileSpy = jest.spyOn(reader, 'findProfile');
        const photoSpy = jest.spyOn(reader, 'findPhotoRef');
        const res = await get(`/users/${randomUUID()}${suffix}`);
        expectError(res, 403, 'permission_denied');
        expect(rbacCalls).toEqual(['users@read']);
        expect(profileSpy).not.toHaveBeenCalled();
        expect(photoSpy).not.toHaveBeenCalled();
        expect(storage.reads).toEqual([]);
        const denied = usersEvents('authz.permission.denied');
        expect(denied[0]).toMatchObject({
          operation: suffix === '' ? 'users.profile.read' : 'users.photo.read',
          permission: 'users',
          action: 'read',
          actorUserId: actorId,
          route:
            suffix === '' ? 'GET /users/:userId' : 'GET /users/:userId/photo',
        });
        expect(JSON.stringify(denied)).not.toContain('targetUserId');
      },
    );

    it('returns 403 on self reads too when users@read is missing', async () => {
      granted.clear();
      grant(actorId, 'users@read_any');
      const res = await get(`/users/${actorId}`);
      expectError(res, 403, 'permission_denied');
    });

    it('returns 503 when the RBAC snapshot is unavailable', async () => {
      rbacDown = true;
      const spy = jest.spyOn(reader, 'findProfile');
      const res = await get(`/users/${actorId}`);
      expectError(res, 503, 'authorization_unavailable');
      expect(spy).not.toHaveBeenCalled();
    });
  });

  describe('step 4: foreign reads require users@read_any before lookup', () => {
    it.each(['', '/photo'])(
      'returns 403 for a non-existent foreign target without querying (%s)',
      async (suffix) => {
        const target = randomUUID();
        const profileSpy = jest.spyOn(reader, 'findProfile');
        const photoSpy = jest.spyOn(reader, 'findPhotoRef');
        const res = await get(`/users/${target}${suffix}`);
        expectError(res, 403, 'permission_denied');
        expect(rbacCalls).toEqual(['users@read', 'users@read_any']);
        expect(profileSpy).not.toHaveBeenCalled();
        expect(photoSpy).not.toHaveBeenCalled();
        const [denied] = usersEvents('users.permission.denied');
        expect(denied).toEqual({
          event: 'users.permission.denied',
          requestId: expect.any(String) as string,
          actorUserId: actorId,
          operation: suffix === '' ? 'users.profile.read' : 'users.photo.read',
          scope: 'foreign',
          route:
            suffix === '' ? 'GET /users/:userId' : 'GET /users/:userId/photo',
          permission: 'users@read_any',
          outcome: 'denied',
          durationMs: expect.any(Number) as number,
        });
        expect(JSON.stringify(denied)).not.toContain(target);
      },
    );

    it('returns 403 for an existing foreign target without read_any', async () => {
      const target = seedTarget();
      const spy = jest.spyOn(reader, 'findProfile');
      const res = await get(`/users/${target}`);
      expectError(res, 403, 'permission_denied');
      expect(spy).not.toHaveBeenCalled();
      expect(res.body).not.toContain(TARGET_NAME);
    });

    it('compares ids verbatim: an upper-cased own id is a foreign read', async () => {
      const res = await get(`/users/${actorId.toUpperCase()}`);
      expectError(res, 403, 'permission_denied');
      expect(rbacCalls).toEqual(['users@read', 'users@read_any']);
    });

    it('returns 404 for an upper-cased own id once read_any is granted', async () => {
      grant(actorId, 'users@read_any');
      const res = await get(`/users/${actorId.toUpperCase()}`);
      expectError(res, 404, 'not_found');
    });

    it('returns 503 and audits when RBAC fails during the read_any check', async () => {
      const target = seedTarget();
      const original = rbac.decide;
      rbac.decide = (request) =>
        request.action === 'read_any'
          ? Promise.reject(new RbacPolicyUnavailableError('snapshot_stale'))
          : original(request);
      try {
        const spy = jest.spyOn(reader, 'findProfile');
        const res = await get(`/users/${target}`);
        expectError(res, 503, 'authorization_unavailable');
        expect(spy).not.toHaveBeenCalled();
        expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
          dependency: 'rbac_policy',
          scope: 'foreign',
          outcome: 'unavailable',
        });
      } finally {
        rbac.decide = original;
      }
    });

    it('self reads never consult users@read_any', async () => {
      const res = await get(`/users/${actorId}`);
      expect(res.statusCode).toBe(200);
      expect(rbacCalls).toEqual(['users@read']);
    });
  });

  describe('GET /users/{userId} profile', () => {
    it('returns exactly the seven canonical fields for self', async () => {
      const res = await get(`/users/${actorId}`);
      expect(res.statusCode).toBe(200);
      expect(res.headers['cache-control']).toBe('no-store');
      const body = res.json<Record<string, unknown>>();
      expect(Object.keys(body).sort()).toEqual(
        [
          'createdAt',
          'displayName',
          'email',
          'id',
          'photoUrl',
          'status',
          'updatedAt',
        ].sort(),
      );
      expect(body).toMatchObject({
        id: actorId,
        email: ACTOR_EMAIL,
        displayName: ACTOR_NAME,
        photoUrl: `${BASE_URL}/users/${actorId}/photo`,
        status: 'active',
        updatedAt: '2026-03-04T05:06:07.000Z',
      });
      expect(body.createdAt).toMatch(
        /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/,
      );
      for (const leak of [PHOTO_KEY, 'argon2', 'password', 'role', '"7"']) {
        expect(res.body).not.toContain(leak);
      }
      expect(res.headers['set-cookie']).toBeUndefined();
    });

    it('returns displayName null and photoUrl null when unset', async () => {
      grant(actorId, 'users@read_any');
      const target = randomUUID();
      h.db.seed(UserEntity, [
        Object.assign(new UserEntity(), {
          id: target,
          email: 'plain@example.com',
          passwordHash: 'x',
          status: USER_STATUSES.ACTIVE,
          displayName: null,
          photoKey: null,
          createdAt: new Date('2026-01-01T00:00:00.000Z'),
          updatedAt: new Date('2026-01-01T00:00:00.000Z'),
        }),
      ]);
      const res = await get(`/users/${target}`);
      expect(res.statusCode).toBe(200);
      expect(res.json()).toMatchObject({ displayName: null, photoUrl: null });
    });

    it.each([
      [USER_STATUSES.ACTIVE, true],
      [USER_STATUSES.PENDING, true],
      [USER_STATUSES.BLOCKED, true],
      [USER_STATUSES.DELETING, false],
      [USER_STATUSES.DELETED, false],
    ])(
      'serves a %s foreign target with photoUrl visible=%s',
      async (status, visible) => {
        grant(actorId, 'users@read_any');
        const target = seedTarget(status);
        const res = await get(`/users/${target}`);
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({
          id: target,
          email: TARGET_EMAIL,
          displayName: TARGET_NAME,
          photoUrl: visible ? `${BASE_URL}/users/${target}/photo` : null,
          status,
          createdAt: '2026-01-02T03:04:05.000Z',
          updatedAt: '2026-02-03T04:05:06.000Z',
        });
        expect(usersEvents('users.read.allowed')).toEqual([
          {
            event: 'users.read.allowed',
            requestId: expect.any(String) as string,
            actorUserId: actorId,
            operation: 'users.profile.read',
            scope: 'foreign',
            targetUserId: target,
            outcome: 'allowed',
            durationMs: expect.any(Number) as number,
          },
        ]);
      },
    );

    it('does not audit successful self reads', async () => {
      await get(`/users/${actorId}`);
      expect(usersEvents('users.read.allowed')).toEqual([]);
    });

    it('returns 404 for a missing foreign target after authorization and audits it', async () => {
      grant(actorId, 'users@read_any');
      const target = randomUUID();
      const res = await get(`/users/${target}`);
      expectError(res, 404, 'not_found');
      expect(usersEvents('users.read.not_found')[0]).toMatchObject({
        targetUserId: target,
        scope: 'foreign',
        outcome: 'not_found',
      });
    });

    it('returns 404 for a well-formed non-UUID id without hitting the database', async () => {
      grant(actorId, 'users@read_any');
      const res = await get('/users/not_a_uuid-123');
      expectError(res, 404, 'not_found');
    });

    it('returns 503 when the users database fails', async () => {
      jest
        .spyOn(reader, 'findProfile')
        .mockRejectedValueOnce(new Error('connection refused to db-host'));
      const res = await get(`/users/${actorId}`);
      expectError(res, 503, 'service_unavailable');
      expect(res.body).not.toContain('db-host');
      expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
        dependency: 'users_db',
        scope: 'self',
        targetUserId: actorId,
      });
    });

    it('is read-only: the user row is unchanged after reads', async () => {
      const before = h.db.all(UserEntity);
      await get(`/users/${actorId}`);
      await get(`/users/${actorId}/photo`);
      expect(h.db.all(UserEntity)).toEqual(before);
    });
  });

  describe('GET /users/{userId}/photo', () => {
    it('streams WebP bytes with the protected headers', async () => {
      const res = await get(`/users/${actorId}/photo`);
      expect(res.statusCode).toBe(200);
      expect(res.headers['content-type']).toBe('image/webp');
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['cache-control']).toBe('private, max-age=300');
      expect(res.rawPayload.equals(PHOTO_BYTES)).toBe(true);
      expect(storage.reads).toEqual([PHOTO_KEY]);
      for (const header of Object.values(res.headers)) {
        expect(String(header)).not.toContain(PHOTO_KEY);
      }
    });

    it('streams a Readable body from storage', async () => {
      storage.mode = 'stream';
      const res = await get(`/users/${actorId}/photo`);
      expect(res.statusCode).toBe(200);
      expect(res.rawPayload.equals(PHOTO_BYTES)).toBe(true);
    });

    it.each([
      [USER_STATUSES.ACTIVE, 200],
      [USER_STATUSES.PENDING, 200],
      [USER_STATUSES.BLOCKED, 200],
      [USER_STATUSES.DELETING, 404],
      [USER_STATUSES.DELETED, 404],
    ])('serves a %s foreign target photo with %s', async (status, code) => {
      grant(actorId, 'users@read_any');
      const target = seedTarget(status);
      const res = await get(`/users/${target}/photo`);
      expect(res.statusCode).toBe(code);
      expect(storage.reads).toEqual(code === 200 ? [PHOTO_KEY] : []);
      if (code === 200) {
        expect(usersEvents('users.read.allowed')[0]).toMatchObject({
          operation: 'users.photo.read',
          scope: 'foreign',
          targetUserId: target,
        });
      } else {
        expectError(res, 404, 'not_found');
      }
    });

    it('returns 404 without calling storage when photo_key is null', async () => {
      grant(actorId, 'users@read_any');
      const target = seedTarget(USER_STATUSES.ACTIVE, null);
      const res = await get(`/users/${target}/photo`);
      expectError(res, 404, 'not_found');
      expect(storage.reads).toEqual([]);
    });

    it('returns 404 for a missing target without calling storage', async () => {
      grant(actorId, 'users@read_any');
      const res = await get(`/users/${randomUUID()}/photo`);
      expectError(res, 404, 'not_found');
      expect(storage.reads).toEqual([]);
    });

    it('returns 503 and alerts on a photo_key/object mismatch', async () => {
      storage.objects.clear();
      const res = await get(`/users/${actorId}/photo`);
      expectError(res, 503, 'service_unavailable');
      expect(usersEvents('users.photo.mismatch')).toEqual([
        {
          event: 'users.photo.mismatch',
          requestId: expect.any(String) as string,
          actorUserId: actorId,
          operation: 'users.photo.read',
          scope: 'self',
          targetUserId: actorId,
          dependency: 'photo_mismatch',
          outcome: 'unavailable',
          durationMs: expect.any(Number) as number,
        },
      ]);
    });

    it('returns a clean 503 when the stream fails before the first byte', async () => {
      storage.mode = 'fail-before-first-byte';
      const res = await get(`/users/${actorId}/photo`);
      expectError(res, 503, 'service_unavailable');
      expect(res.headers['content-type']).toContain('application/json');
      expect(res.body).not.toContain('ECONNRESET');
      expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
        dependency: 'photo_storage',
        targetUserId: actorId,
      });
      expect(usersEvents('users.read.allowed')).toEqual([]);
      expect(h.logs.lines.join('\n')).not.toContain('ECONNRESET');
    });

    it('audits and aborts when the stream fails after the first byte', async () => {
      storage.mode = 'fail-after-first-byte';
      const res = await get(`/users/${actorId}/photo`).catch(() => null);
      if (res !== null) {
        expect(res.statusCode).toBe(200);
        expect(res.rawPayload.equals(PHOTO_BYTES)).toBe(false);
        expect(res.body).not.toContain('ECONNRESET');
      }
      await new Promise((resolve) => setImmediate(resolve));
      expect(usersEvents('users.dependency.unavailable')).toEqual([
        expect.objectContaining({
          dependency: 'photo_stream',
          outcome: 'unavailable',
        }) as Record<string, unknown>,
      ]);
      expect(h.logs.lines.join('\n')).not.toContain('ECONNRESET');
    });

    it('returns 503 when the stored object exceeds the size cap', async () => {
      storage.objects.set(PHOTO_KEY, Buffer.alloc(2048, 1));
      const res = await get(`/users/${actorId}/photo`);
      expectError(res, 503, 'service_unavailable');
      expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
        dependency: 'photo_storage',
      });
    });

    it('fails closed on an unsafe stored photo_key without calling storage', async () => {
      grant(actorId, 'users@read_any');
      const target = seedTarget(USER_STATUSES.ACTIVE, '../../etc/passwd');
      const res = await get(`/users/${target}/photo`);
      expectError(res, 503, 'service_unavailable');
      expect(res.body).not.toContain('passwd');
      expect(storage.reads).toEqual([]);
      expect(usersEvents('users.photo.mismatch')).toEqual([]);
      expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
        dependency: 'photo_key_invalid',
        targetUserId: target,
      });
      expect(h.logs.lines.join('\n')).not.toContain('passwd');
    });

    it.each<StorageMode>(['unavailable', 'throws'])(
      'returns 503 when storage is %s',
      async (mode) => {
        storage.mode = mode;
        const res = await get(`/users/${actorId}/photo`);
        expectError(res, 503, 'service_unavailable');
        expect(usersEvents('users.dependency.unavailable')[0]).toMatchObject({
          dependency: 'photo_storage',
        });
        expect(h.logs.lines.join('\n')).not.toContain('s3 failure');
      },
    );
  });

  describe('step 5: per-actor rate limits', () => {
    it('allows 120 self requests per minute across profile and photo, then 429', async () => {
      for (let index = 0; index < 120; index += 1) {
        const suffix = index % 2 === 0 ? '' : '/photo';
        const res = await get(`/users/${actorId}${suffix}`);
        expect(res.statusCode).toBe(200);
      }
      const limited = await get(`/users/${actorId}/photo`);
      expectError(limited, 429, 'rate_limited');
      expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
      expect(usersEvents('users.read.rate_limited')[0]).toMatchObject({
        scope: 'self',
        outcome: 'rate_limited',
        targetUserId: actorId,
      });
    });

    it('allows 60 foreign requests per minute across profile and photo, then 429', async () => {
      grant(actorId, 'users@read_any');
      const target = seedTarget();
      for (let index = 0; index < 60; index += 1) {
        const suffix = index % 2 === 0 ? '' : '/photo';
        const res = await get(`/users/${target}${suffix}`);
        expect(res.statusCode).toBe(200);
      }
      const limited = await get(`/users/${target}`);
      expectError(limited, 429, 'rate_limited');
      expect(limited.headers['retry-after']).toBeDefined();

      const otherTarget = await get(`/users/${randomUUID()}/photo`);
      expectError(otherTarget, 429, 'rate_limited');

      const self = await get(`/users/${actorId}`);
      expect(self.statusCode).toBe(200);
    });

    it('does not consume the budget for requests denied before authorization', async () => {
      for (let index = 0; index < 70; index += 1) {
        const res = await get(`/users/${randomUUID()}`);
        expect(res.statusCode).toBe(403);
      }
      grant(actorId, 'users@read_any');
      const target = seedTarget();
      const res = await get(`/users/${target}`);
      expect(res.statusCode).toBe(200);
    });
  });

  describe('429 does not reveal target existence', () => {
    it('answers identically for existing and non-existent foreign targets', async () => {
      grant(actorId, 'users@read_any');
      const target = seedTarget();
      for (let index = 0; index < 60; index += 1) {
        await get(`/users/${target}`);
      }
      const existing = await get(`/users/${target}`);
      const missing = await get(`/users/${randomUUID()}`);
      const pick = (res: Response) => ({
        status: res.statusCode,
        body: res.body,
        retryAfter: res.headers['retry-after'],
        contentType: res.headers['content-type'],
        cacheControl: res.headers['cache-control'],
        headerNames: Object.keys(res.headers)
          .filter((name) => name !== 'date')
          .sort(),
      });
      expect(existing.statusCode).toBe(429);
      expect(pick(missing)).toEqual(pick(existing));
    });
  });

  describe('redaction', () => {
    it('never logs profile data, photo keys, bytes, or session secrets', async () => {
      grant(actorId, 'users@read_any');
      const target = seedTarget();
      await get(`/users/${target}`);
      await get(`/users/${target}/photo`);
      await get(`/users/${actorId}`);
      await get(`/users/${randomUUID()}/photo`);
      storage.objects.clear();
      await get(`/users/${actorId}/photo`);
      storage.mode = 'throws';
      await get(`/users/${target}/photo`);

      const logs = h.logs.lines.join('\n');
      expect(auditEvents().length).toBeGreaterThan(0);
      for (const secret of [
        ACTOR_EMAIL,
        TARGET_EMAIL,
        ACTOR_NAME,
        TARGET_NAME,
        BASE_URL,
        '/photo',
        PHOTO_KEY,
        'photos/',
        'WEBP',
        PHOTO_BYTES.toString('base64'),
        access,
        'argon2',
        'access_token',
        'Cookie',
      ]) {
        expect(logs).not.toContain(secret);
      }
    });
  });

  describe('documentation and readiness', () => {
    it('documents both operations with response schemas', () => {
      const document = createOpenApiDocument(h.app);
      const profile = document.paths['/users/{userId}']?.get;
      const photo = document.paths['/users/{userId}/photo']?.get;
      expect(Object.keys(profile?.responses ?? {}).sort()).toEqual(
        ['200', '400', '401', '403', '404', '429', '503'].sort(),
      );
      expect(Object.keys(photo?.responses ?? {}).sort()).toEqual(
        ['200', '400', '401', '403', '404', '429', '503'].sort(),
      );
      expect(JSON.stringify(photo?.responses['200'])).toContain('image/webp');
      expect(profile?.security).toContainEqual({ access_token: [] });
      const schemas = document.components?.schemas ?? {};
      const response = schemas.UserProfileResponse as {
        properties: Record<string, unknown>;
      };
      expect(Object.keys(response.properties).sort()).toEqual(
        [
          'createdAt',
          'displayName',
          'email',
          'id',
          'photoUrl',
          'status',
          'updatedAt',
        ].sort(),
      );
    });

    it('reports photo storage health', async () => {
      const health = h.app.get(PhotoStorageHealthService);
      await expect(health.isHealthy()).resolves.toBe(true);
      storage.healthy = false;
      await expect(health.isHealthy()).resolves.toBe(false);
    });
  });
});
