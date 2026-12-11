import { Test, TestingModule } from '@nestjs/testing';
import { HealthCheckService } from '@nestjs/terminus';
import { HealthService } from './health.service';

describe('HealthService', () => {
  let service: HealthService;
  const check = jest.fn();

  beforeEach(async () => {
    check.mockReset();
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HealthService,
        { provide: HealthCheckService, useValue: { check } },
      ],
    }).compile();

    service = module.get<HealthService>(HealthService);
  });

  it('returns an ok response without running any check', () => {
    expect(service.getEmptyResponse()).toEqual({ status: 'ok', details: {} });
    expect(check).not.toHaveBeenCalled();
  });

  it('delegates to the terminus HealthCheckService', async () => {
    const result = { status: 'ok', details: {} };
    check.mockResolvedValue(result);

    await expect(service.checkHealth()).resolves.toBe(result);
    expect(check).toHaveBeenCalledWith([]);
  });
});
