import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { RbacGrant } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import { RbacSnapshotService } from './rbac-snapshot.service';

const GRANT: RbacGrant = {
  roleId: 'r-user',
  permission: 'profile',
  action: 'read',
};

function storeMock() {
  return {
    readVersion: jest.fn<Promise<string>, []>(),
    readGrants: jest.fn<Promise<readonly RbacGrant[]>, []>(),
    readUserRoleIds: jest.fn<Promise<readonly string[]>, [string]>(),
  } satisfies RbacPolicyStorePort;
}

describe('RbacSnapshotService', () => {
  let store: ReturnType<typeof storeMock>;
  let service: RbacSnapshotService;

  beforeEach(() => {
    store = storeMock();
    service = new RbacSnapshotService(store);
  });

  it('loads the full snapshot on first use', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readGrants.mockResolvedValue([GRANT]);

    const snapshot = await service.current();

    expect(snapshot.version).toBe('1');
    expect(snapshot.grantsByRole.get('r-user')?.has('profile@read')).toBe(true);
  });

  it('reuses the snapshot while the policy version is unchanged', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readGrants.mockResolvedValue([GRANT]);

    const first = await service.current();
    const second = await service.current();

    expect(second).toBe(first);
    expect(store.readGrants).toHaveBeenCalledTimes(1);
  });

  it('reloads and swaps the whole snapshot when the version changes', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readGrants.mockResolvedValue([GRANT]);
    const first = await service.current();

    store.readVersion.mockResolvedValue('2');
    store.readGrants.mockResolvedValue([]);
    const second = await service.current();

    expect(second).not.toBe(first);
    expect(second.version).toBe('2');
    expect(second.grantsByRole.size).toBe(0);
    expect(first.grantsByRole.size).toBe(1);
  });

  it('never falls back to a stale snapshot when the reload fails', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readGrants.mockResolvedValue([GRANT]);
    await service.current();

    store.readVersion.mockResolvedValue('2');
    store.readGrants.mockRejectedValue(new Error('connection reset'));

    await expect(service.current()).rejects.toBeInstanceOf(
      RbacPolicyUnavailableError,
    );
    await expect(service.current()).rejects.toBeInstanceOf(
      RbacPolicyUnavailableError,
    );
  });

  it('fails closed when the version cannot be read', async () => {
    store.readVersion.mockRejectedValue(new Error('timeout'));
    await expect(service.current()).rejects.toMatchObject({
      code: 'authorization_unavailable',
      reason: 'store_failure',
    });
  });

  it('fails closed on a malformed version', async () => {
    store.readVersion.mockResolvedValue('latest');
    await expect(service.current()).rejects.toMatchObject({
      reason: 'invalid_version',
    });
  });

  it('propagates store-specific unavailability reasons', async () => {
    store.readVersion.mockRejectedValue(
      new RbacPolicyUnavailableError('missing_version'),
    );
    await expect(service.current()).rejects.toMatchObject({
      reason: 'missing_version',
    });
  });

  it('coalesces concurrent reloads for the same version', async () => {
    store.readVersion.mockResolvedValue('3');
    let release: (grants: RbacGrant[]) => void = () => undefined;
    store.readGrants.mockReturnValue(
      new Promise((resolve) => {
        release = resolve;
      }),
    );

    const pending = [service.current(), service.current(), service.current()];
    await new Promise((resolve) => setImmediate(resolve));
    release([GRANT]);
    const snapshots = await Promise.all(pending);

    expect(store.readGrants).toHaveBeenCalledTimes(1);
    expect(new Set(snapshots).size).toBe(1);
  });

  it('retries when the version moves during load and adopts the newer one', async () => {
    store.readVersion
      .mockResolvedValueOnce('4')
      .mockResolvedValueOnce('5')
      .mockResolvedValue('5');
    store.readGrants.mockResolvedValue([GRANT]);

    const snapshot = await service.current();

    expect(snapshot.version).toBe('5');
    expect(store.readGrants).toHaveBeenCalledTimes(2);
  });

  it('gives up when the version keeps moving', async () => {
    let version = 10;
    store.readVersion.mockImplementation(() =>
      Promise.resolve(String(version++)),
    );
    store.readGrants.mockResolvedValue([GRANT]);

    await expect(service.current()).rejects.toMatchObject({
      reason: 'snapshot_unstable',
    });
  });

  it('does not let an older concurrent load replace a newer snapshot', async () => {
    let releaseOld: (grants: RbacGrant[]) => void = () => undefined;
    store.readVersion.mockResolvedValueOnce('1');
    store.readGrants.mockReturnValueOnce(
      new Promise((resolve) => {
        releaseOld = resolve;
      }),
    );
    const oldLoad = service.current();
    await new Promise((resolve) => setImmediate(resolve));

    store.readVersion.mockResolvedValue('2');
    store.readGrants.mockResolvedValue([]);
    const fresh = await service.current();

    store.readVersion.mockResolvedValueOnce('1');
    releaseOld([GRANT]);
    await oldLoad;

    store.readVersion.mockResolvedValue('2');
    expect(await service.current()).toBe(fresh);
  });
});
