import { RbacHealthService } from './rbac-health.service';
import type { RbacSnapshotService } from './rbac-snapshot.service';

describe('RbacHealthService', () => {
  it('is ready once a snapshot is loaded and tries a load otherwise', async () => {
    const isLoaded = jest.fn().mockReturnValueOnce(true).mockReturnValue(false);
    const current = jest
      .fn()
      .mockResolvedValueOnce({})
      .mockRejectedValueOnce(new Error('down'));
    const health = new RbacHealthService({
      isLoaded,
      current,
    } as unknown as RbacSnapshotService);

    await expect(health.isReady()).resolves.toBe(true);
    await expect(health.isReady()).resolves.toBe(true);
    await expect(health.isReady()).resolves.toBe(false);
  });
});
