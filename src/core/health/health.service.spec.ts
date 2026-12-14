import { Test, TestingModule } from '@nestjs/testing';
import {
  HealthCheckService,
  HealthIndicatorService,
  TypeOrmHealthIndicator,
} from '@nestjs/terminus';
import { ConfigService } from '@/core/config/config.service';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { HealthService } from './health.service';

describe('HealthService', () => {
  const check = jest.fn();
  const pingCheck = jest.fn();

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
      ],
    }).compile();

    return module.get<HealthService>(HealthService);
  }

  beforeEach(() => {
    check.mockReset();
    pingCheck.mockReset();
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
    expect(check).toHaveBeenCalledWith([]);
  });

  it('readiness runs the auth key and database indicators', async () => {
    const service = await createService();
    check.mockImplementation((indicators: Array<() => unknown>) =>
      Promise.all(indicators.map((indicator) => indicator())),
    );
    pingCheck.mockResolvedValue({ database: { status: 'up' } });

    await expect(service.checkReadiness()).resolves.toEqual([
      { auth_keys: { status: 'up' } },
      { database: { status: 'up' } },
    ]);
    expect(pingCheck).toHaveBeenCalledWith('database');
  });

  it('reports auth keys down (without values) when a key is short', async () => {
    const service = await createService(
      makeConfig({ JWT_REFRESH_SECRET: 'too-short' }),
    );

    const result = service.checkAuthKeys();

    expect(result).toEqual({ auth_keys: { status: 'down', problems: 1 } });
    expect(JSON.stringify(result)).not.toContain('too-short');
  });
});
