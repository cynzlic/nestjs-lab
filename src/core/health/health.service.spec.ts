import { Test, TestingModule } from '@nestjs/testing';
import {
  HealthCheckService,
  HealthIndicatorService,
  TypeOrmHealthIndicator,
} from '@nestjs/terminus';
import { HealthService } from './health.service';
import {
  READINESS_INDICATORS,
  type ReadinessIndicator,
} from './readiness-indicator';

describe('HealthService', () => {
  const check = jest.fn();
  const pingCheck = jest.fn();

  async function createService(
    indicators?: ReadinessIndicator[],
  ): Promise<HealthService> {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HealthService,
        HealthIndicatorService,
        { provide: HealthCheckService, useValue: { check } },
        { provide: TypeOrmHealthIndicator, useValue: { pingCheck } },
        ...(indicators
          ? [{ provide: READINESS_INDICATORS, useValue: indicators }]
          : []),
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

  const runIndicators = () =>
    check.mockImplementation((indicators: Array<() => unknown>) =>
      Promise.all(indicators.map((indicator) => indicator())),
    );

  it('readiness runs only the database ping without module indicators', async () => {
    const service = await createService();
    runIndicators();
    pingCheck.mockResolvedValue({ database: { status: 'up' } });

    await expect(service.checkReadiness()).resolves.toEqual([
      { database: { status: 'up' } },
    ]);
  });

  it('readiness runs module indicators before the database ping', async () => {
    const service = await createService([
      { key: 'auth_keys', check: () => ({ ready: true }) },
    ]);
    runIndicators();
    pingCheck.mockResolvedValue({ database: { status: 'up' } });

    await expect(service.checkReadiness()).resolves.toEqual([
      { auth_keys: { status: 'up' } },
      { database: { status: 'up' } },
    ]);
    expect(pingCheck).toHaveBeenCalledWith('database');
  });

  it('reports a not-ready indicator as down with its details', async () => {
    const service = await createService([
      {
        key: 'auth_keys',
        check: () =>
          Promise.resolve({ ready: false, details: { problems: 1 } }),
      },
    ]);
    runIndicators();
    pingCheck.mockResolvedValue({ database: { status: 'up' } });

    await expect(service.checkReadiness()).resolves.toEqual([
      { auth_keys: { status: 'down', problems: 1 } },
      { database: { status: 'up' } },
    ]);
  });
});
