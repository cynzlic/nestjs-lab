import { AuditChannelHealthService } from './audit-channel-health.service';
import { AuthorizationHealthService } from './authorization-health.service';
import type { OperationRegistryService } from './operation-registry.service';

describe('AuthorizationHealthService', () => {
  const isReady = jest.fn();
  const defects = jest.fn();
  const channel = new AuditChannelHealthService();
  const service = new AuthorizationHealthService(
    { isReady, defects } as unknown as OperationRegistryService,
    channel,
  );

  it('reports route readiness', () => {
    isReady.mockReturnValue(false);
    defects.mockReturnValue([{ route: 'GET /x', defect: 'missing' }]);
    expect(service.readiness()).toEqual({ ready: false, routeDefects: 1 });
  });

  it('tracks consecutive audit sink failures and recovers on success', () => {
    expect(service.auditChannelStatus()).toEqual({
      healthy: true,
      consecutiveFailures: 0,
    });
    channel.markFailure();
    channel.markFailure();
    expect(service.auditChannelStatus()).toEqual({
      healthy: false,
      consecutiveFailures: 2,
    });
    channel.markSuccess();
    expect(service.auditChannelStatus().healthy).toBe(true);
  });
});
