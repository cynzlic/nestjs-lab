import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@/core/config/config.service';
import { HealthController } from './health.controller';
import { HealthService } from './health.service';

describe('HealthController', () => {
  const healthService = {
    getEmptyResponse: jest.fn(() => ({ status: 'ok', details: {} })),
    checkHealth: jest.fn(() => Promise.resolve({ status: 'ok', details: {} })),
  };
  let healthCheckEnabled: boolean;

  async function createController(): Promise<HealthController> {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [HealthController],
      providers: [
        { provide: HealthService, useValue: healthService },
        // Joi converts the env value, so at runtime the flag is a real boolean.
        { provide: ConfigService, useValue: { get: () => healthCheckEnabled } },
      ],
    }).compile();

    return module.get<HealthController>(HealthController);
  }

  beforeEach(() => jest.clearAllMocks());

  it('returns the empty response when health checks are disabled', async () => {
    healthCheckEnabled = false;
    const controller = await createController();

    await expect(controller.check()).resolves.toEqual({
      status: 'ok',
      details: {},
    });
    expect(healthService.checkHealth).not.toHaveBeenCalled();
  });

  it('runs the health check when enabled', async () => {
    healthCheckEnabled = true;
    const controller = await createController();

    await controller.check();

    expect(healthService.checkHealth).toHaveBeenCalledTimes(1);
    expect(healthService.getEmptyResponse).not.toHaveBeenCalled();
  });
});
