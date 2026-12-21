import { randomUUID } from 'crypto';
import {
  Global,
  type LoggerService,
  Module,
  type InjectionToken,
  type Type,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  FastifyAdapter,
  type NestFastifyApplication,
} from '@nestjs/platform-fastify';
import { ThrottlerModule } from '@nestjs/throttler';
import fastifyCookie from '@fastify/cookie';
import type { FastifyCorsOptions } from '@fastify/cors';
import { DataSource } from 'typeorm';
import type { InjectOptions, Response } from 'light-my-request';
import { ConfigService } from '@/core/config/config.service';
import { AuthModule } from '@auth/auth.module';
import { MAIL_SENDER_PORT } from '@auth/application/ports/mail-sender.port';
import {
  USER_STATUSES,
  UserEntity,
  type UserStatus,
} from '@auth/domain/entities/user.entity';
import { Argon2PasswordHasher } from '@auth/infrastructure/crypto/argon2-password.hasher';
import { TEST_AUTH_ENV } from '@auth/testing/auth-config.fixture';
import { InMemoryDataSource } from '@auth/testing/in-memory-data-source';
import { ROLES, RoleEntity } from '@/modules/rbac/domain/entities/role.entity';
import { UserRoleEntity } from '@/modules/rbac/domain/entities/user-role.entity';
import { RbacPolicyEntity } from '@/modules/rbac/domain/entities/rbac-policy.entity';
import { PermissionEntity } from '@/modules/rbac/domain/entities/permission.entity';
import { PermissionActionEntity } from '@/modules/rbac/domain/entities/permission-action.entity';
import { RoleGrantEntity } from '@/modules/rbac/domain/entities/role-grant.entity';
import { RoleGrantActionEntity } from '@/modules/rbac/domain/entities/role-grant-action.entity';
import { AuthorizationModule } from '@/modules/authorization/authorization.module';

export const SELF_ORIGIN = TEST_AUTH_ENV.APP_PUBLIC_URL;
export const TRUSTED_ORIGIN = TEST_AUTH_ENV.AUTH_TRUSTED_ORIGINS;
export const PASSWORD = '  Correct horse 42  ';

export class FakeMailer {
  readonly codes: string[] = [];
  readonly tokens: string[] = [];
  failing = false;

  sendLoginCode({ code }: { code: string }): Promise<void> {
    return this.deliver(() => this.codes.push(code));
  }

  sendLoginLink({ token }: { token: string }): Promise<void> {
    return this.deliver(() => this.tokens.push(token));
  }

  sendVerificationCode({ code }: { code: string }): Promise<void> {
    return this.deliver(() => this.codes.push(code));
  }

  sendVerificationLink({ token }: { token: string }): Promise<void> {
    return this.deliver(() => this.tokens.push(token));
  }

  private deliver(record: () => void): Promise<void> {
    if (this.failing) {
      return Promise.reject(new Error('SMTP connection refused'));
    }
    record();
    return Promise.resolve();
  }
}

export class CapturingLogger implements LoggerService {
  readonly lines: string[] = [];

  log(message: unknown): void {
    this.capture(message);
  }

  error(message: unknown): void {
    this.capture(message);
  }

  warn(message: unknown): void {
    this.capture(message);
  }

  debug(message: unknown): void {
    this.capture(message);
  }

  verbose(message: unknown): void {
    this.capture(message);
  }

  events(): string[] {
    return this.lines
      .filter((line) => line.startsWith('{"event"'))
      .map((line) => (JSON.parse(line) as { event: string }).event);
  }

  private capture(message: unknown): void {
    this.lines.push(
      typeof message === 'string' ? message : JSON.stringify(message),
    );
  }
}

export interface AuthHttpHarness {
  app: NestFastifyApplication;
  db: InMemoryDataSource;
  mail: FakeMailer;
  logs: CapturingLogger;
  env: Record<string, unknown>;
  seedUser(
    email: string,
    status?: UserStatus,
    withRole?: boolean,
  ): Promise<string>;
  post(url: string, options?: RequestOptions): Promise<Response>;
  get(url: string, options?: RequestOptions): Promise<Response>;
  request(
    method: HttpMethod,
    url: string,
    options?: RequestOptions,
  ): Promise<Response>;
  userRoleId: string;
  roleId(name: string): string;
  policyVersion(): string;
  bumpPolicy(): Promise<void>;
  grant(permission: string, action: string, roleId?: string): Promise<void>;
  assignRole(userId: string, roleId: string): void;
  close(): Promise<void>;
}

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface HarnessExtras {
  controllers?: Type<unknown>[];
  providerOverrides?: ReadonlyArray<[InjectionToken, unknown]>;
  cors?: FastifyCorsOptions;
  beforeInit?: (db: InMemoryDataSource) => void | Promise<void>;
}

export interface RequestOptions {
  body?: Record<string, unknown>;
  cookies?: Record<string, string>;
  headers?: Record<string, string>;
  ip?: string;
}

const hasher = new Argon2PasswordHasher();
let cachedHash: Promise<string> | null = null;

function passwordHash(): Promise<string> {
  cachedHash ??= hasher.hash(PASSWORD);
  return cachedHash;
}

export async function createAuthHttpHarness(
  overrides: Record<string, unknown> = {},
  extras: HarnessExtras = {},
): Promise<AuthHttpHarness> {
  const env: Record<string, unknown> = {
    ...TEST_AUTH_ENV,
    LOGIN_EMAIL_CONFIRMATION_ENABLED: 'false',
    LOGIN_EMAIL_CONFIRMATION_METHOD: 'otp',
    LOGIN_CONFIRM_PAGE_URL: 'https://app.trusted.test/login/confirm',
    REGISTRATION_CONFIRMATION_REQUIRED: 'false',
    REGISTRATION_CONFIRMATION_METHOD: 'otp',
    REGISTRATION_RATE_LIMIT: '5',
    REGISTRATION_RATE_TTL_MS: '60000',
    ...overrides,
  };
  const config = { get: (key: string) => env[key] };
  const db = new InMemoryDataSource();
  const mail = new FakeMailer();
  const logs = new CapturingLogger();
  const userRole = Object.assign(new RoleEntity(), {
    id: randomUUID(),
    name: ROLES.USER,
    createdAt: new Date(),
  });
  db.seed(RoleEntity, [userRole]);
  db.seed(RbacPolicyEntity, [
    Object.assign(new RbacPolicyEntity(), { id: 1, version: '1' }),
  ]);
  await extras.beforeInit?.(db);

  @Global()
  @Module({
    providers: [
      { provide: DataSource, useValue: db },
      { provide: ConfigService, useValue: config },
    ],
    exports: [DataSource, ConfigService],
  })
  class TestInfrastructureModule {}

  let builder = Test.createTestingModule({
    imports: [
      TestInfrastructureModule,
      ThrottlerModule.forRoot([{ ttl: 60_000, limit: 1_000 }]),
      AuthModule,
      AuthorizationModule,
    ],
    controllers: extras.controllers ?? [],
  })
    .overrideProvider(MAIL_SENDER_PORT)
    .useValue(mail);
  for (const [token, value] of extras.providerOverrides ?? []) {
    builder = builder.overrideProvider(token).useValue(value);
  }
  const moduleRef = await builder.compile();

  const app = moduleRef.createNestApplication<NestFastifyApplication>(
    new FastifyAdapter(),
    { logger: logs },
  );
  if (extras.cors) {
    app.enableCors(extras.cors);
  }
  await app.register(fastifyCookie);
  await app.init();
  await app.getHttpAdapter().getInstance().ready();

  const send = (
    method: HttpMethod,
    url: string,
    options: RequestOptions = {},
  ) => {
    const request: InjectOptions = {
      method,
      url,
      remoteAddress: options.ip ?? '203.0.113.10',
      headers: {
        ...(method === 'GET' ? {} : { origin: SELF_ORIGIN }),
        ...options.headers,
      },
      cookies: options.cookies,
    };
    const headers = request.headers as Record<string, string>;
    if (headers.origin === '') {
      delete headers.origin;
    }
    if (options.body !== undefined) {
      request.payload = options.body;
    }
    return app.inject(request);
  };

  return {
    app,
    db,
    mail,
    logs,
    env,
    async seedUser(email, status = USER_STATUSES.ACTIVE, withRole = true) {
      const id = randomUUID();
      db.seed(UserEntity, [
        Object.assign(new UserEntity(), {
          id,
          email,
          passwordHash: await passwordHash(),
          status,
          createdAt: new Date(),
        }),
      ]);
      if (!withRole) {
        return id;
      }
      db.seed(UserRoleEntity, [
        Object.assign(new UserRoleEntity(), {
          userId: id,
          roleId: userRole.id,
          assignedAt: new Date(),
        }),
      ]);
      return id;
    },
    post: (url, options) => send('POST', url, options),
    get: (url, options) => send('GET', url, options),
    request: send,
    userRoleId: userRole.id,
    roleId: (name) => {
      const role = db.all(RoleEntity).find((row) => row.name === name);
      if (role === undefined) {
        throw new Error(`role ${name} is not seeded`);
      }
      return role.id;
    },
    policyVersion: () => String(db.all(RbacPolicyEntity)[0]?.version),
    bumpPolicy: () => bumpPolicy(db),
    grant: (permission, action, roleId = userRole.id) =>
      grantAction(db, permission, action, roleId),
    assignRole: (userId, roleId) => {
      db.seed(UserRoleEntity, [
        Object.assign(new UserRoleEntity(), {
          userId,
          roleId,
          assignedAt: new Date(),
        }),
      ]);
    },
    close: () => app.close(),
  };
}

export async function bumpPolicy(db: InMemoryDataSource): Promise<void> {
  const current = db.all(RbacPolicyEntity)[0];
  await db
    .getRepository(RbacPolicyEntity)
    .update({ id: 1 }, { version: String(BigInt(current.version) + 1n) });
}

export async function grantAction(
  db: InMemoryDataSource,
  permissionName: string,
  action: string,
  roleId: string,
): Promise<void> {
  const now = new Date();
  let permission = db
    .all(PermissionEntity)
    .find((row) => row.name === permissionName);
  if (permission === undefined) {
    permission = Object.assign(new PermissionEntity(), {
      id: randomUUID(),
      name: permissionName,
      description: null,
      createdAt: now,
      updatedAt: now,
    });
    db.seed(PermissionEntity, [permission]);
  }
  const permissionId = permission.id;
  if (
    !db
      .all(PermissionActionEntity)
      .some((row) => row.permissionId === permissionId && row.action === action)
  ) {
    db.seed(PermissionActionEntity, [
      Object.assign(new PermissionActionEntity(), { permissionId, action }),
    ]);
  }
  let grant = db
    .all(RoleGrantEntity)
    .find((row) => row.roleId === roleId && row.permissionId === permissionId);
  if (grant === undefined) {
    grant = Object.assign(new RoleGrantEntity(), {
      id: randomUUID(),
      roleId,
      permissionId,
      allActions: false,
      createdAt: now,
      updatedAt: now,
    });
    db.seed(RoleGrantEntity, [grant]);
  }
  const grantId = grant.id;
  if (
    !grant.allActions &&
    !db
      .all(RoleGrantActionEntity)
      .some((row) => row.grantId === grantId && row.action === action)
  ) {
    db.seed(RoleGrantActionEntity, [
      Object.assign(new RoleGrantActionEntity(), {
        grantId,
        permissionId,
        action,
      }),
    ]);
  }
  await bumpPolicy(db);
}

export function setCookieHeaders(response: Response): string[] {
  const header = response.headers['set-cookie'];
  if (header === undefined) {
    return [];
  }
  return Array.isArray(header) ? header : [header];
}

export function cookieValue(
  response: Response,
  name: string,
): string | undefined {
  return response.cookies.find((cookie) => cookie.name === name)?.value;
}
