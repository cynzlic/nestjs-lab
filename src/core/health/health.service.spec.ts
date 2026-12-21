import { Test, TestingModule } from '@nestjs/testing';
import {
  HealthCheckService,
  HealthIndicatorService,
  TypeOrmHealthIndicator,
} from '@nestjs/terminus';
import { ConfigService } from '@/core/config/config.service';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { AuthorizationHealthService } from '@/modules/authorization/application/services/authorization-health.service';
import { PhotoStorageHealthService } from '@/modules/users/application/services/photo-storage-health.service';
import { HealthService } from './health.service';

describe('HealthService', () => {
  const check = jest.fn();
  const pingCheck = jest.fn();
  const readiness = jest.fn();
  const auditChannelStatus = jest.fn();
  const photoStorageHealthy = jest.fn();

  async function createService(
    config: ConfigService = makeConfig(),
  ): Promise<HealthService> {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HealthService,
        HealthIndicatorService,
        { provide: HealthCheckService, useValue: { check } },
        { provide: TypeOrmHealthIndicator, useValue: { pingCheck } },
        { provide: ConfigService, useValue: config },
        {
          provide: AuthorizationHealthService,
          useValue: { readiness, auditChannelStatus },
        },
        {
          provide: PhotoStorageHealthService,
          useValue: { isHealthy: photoStorageHealthy },
        },
      ],
    }).compile();

    return module.get<HealthService>(HealthService);
  }

  beforeEach(() => {
    check.mockReset();
    pingCheck.mockReset();
    readiness.mockReset().mockReturnValue({ ready: true, routeDefects: 0 });
    auditChannelStatus
      .mockReset()
      .mockReturnValue({ healthy: true, consecutiveFailures: 0 });
    photoStorageHealthy.mockReset().mockResolvedValue(true);
  });

  it('returns an ok response without running any check', async () => {
    const service = await createService();
    expect(service.getEmptyResponse()).toEqual({ status: 'ok', details: {} });
    expect(check).not.toHaveBeenCalled();
  });

  it('delegates to the terminus HealthCheckService', async () => {
    const service = await createService();
    const result = { status: 'ok', details: {} };
    check.mockResolvedValue(result);

    await expect(service.checkHealth()).resolves.toBe(result);
    expect(check).toHaveBeenCalledWith([expect.any(Function)]);
  });

  it('readiness runs the auth key and database indicators', async () => {
    const service = await createService();
    check.mockImplementation((indicators: Array<() => unknown>) =>
      Promise.all(indicators.map((indicator) => indicator())),
    );
    pingCheck.mockResolvedValue({ database: { status: 'up' } });

    await expect(service.checkReadiness()).resolves.toEqual([
      { auth_keys: { status: 'up' } },
      { authorization: { status: 'up' } },
      { database: { status: 'up' } },
      { photo_storage: { status: 'up' } },
    ]);
    expect(pingCheck).toHaveBeenCalledWith('database');
  });

  it('blocks readiness while route declarations are defective', async () => {
    const service = await createService();
    readiness.mockReturnValue({ ready: false, routeDefects: 2 });

    expect(service.checkAuthorizationRoutes()).toEqual({
      authorization: { status: 'down' },
    });
  });

  it('reports the audit log channel without blocking readiness', async () => {
    const service = await createService();
    expect(service.checkAuditChannel()).toEqual({
      audit_log: { status: 'up' },
    });

    auditChannelStatus.mockReturnValue({
      healthy: false,
      consecutiveFailures: 3,
    });
    expect(service.checkAuditChannel()).toEqual({
      audit_log: { status: 'down' },
    });
  });

  it('reports auth keys down (without values) when a key is short', async () => {
    const service = await createService(
      makeConfig({ JWT_REFRESH_SECRET: 'too-short' }),
    );

    const result = service.checkAuthKeys();

    expect(result).toEqual({ auth_keys: { status: 'down', problems: 1 } });
    expect(JSON.stringify(result)).not.toContain('too-short');
  });

  it('blocks readiness while photo storage is unreachable', async () => {
    const service = await createService();
    photoStorageHealthy.mockResolvedValue(false);
    await expect(service.checkPhotoStorage()).resolves.toEqual({
      photo_storage: { status: 'down' },
    });
  });
});
