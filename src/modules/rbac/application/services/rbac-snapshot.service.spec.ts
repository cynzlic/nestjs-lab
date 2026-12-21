import type { RbacPolicyStorePort } from '@/modules/rbac/application/ports/rbac-policy-store.port';
import { RbacPolicyUnavailableError } from '@/modules/rbac/domain/errors/rbac.errors';
import type { RbacPolicyData } from '@/modules/rbac/domain/policies/rbac-snapshot.policy';
import {
  RbacSnapshotService,
  SNAPSHOT_FAILURE_AUDIT_INTERVAL_MS,
} from './rbac-snapshot.service';

const POLICY: RbacPolicyData = {
  roleIds: ['r-user'],
  permissions: [{ id: 'p-users', name: 'users', actions: ['read'] }],
  grants: [
    {
      roleId: 'r-user',
      permissionId: 'p-users',
      allActions: false,
      actions: ['read'],
    },
  ],
};
const EMPTY: RbacPolicyData = { roleIds: [], permissions: [], grants: [] };

function storeMock() {
  return {
    readVersion: jest.fn<Promise<string>, []>(),
    readPolicy: jest.fn<Promise<RbacPolicyData>, []>(),
    readUserRoleIds: jest.fn<Promise<readonly string[]>, [string]>(),
  } satisfies RbacPolicyStorePort;
}

describe('RbacSnapshotService', () => {
  let store: ReturnType<typeof storeMock>;
  let service: RbacSnapshotService;
  let audit: { record: jest.Mock };

  beforeEach(() => {
    store = storeMock();
    audit = { record: jest.fn() };
    service = new RbacSnapshotService(store, audit);
  });

  it('loads the full snapshot on first use', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);

    const snapshot = await service.current();

    expect(snapshot.version).toBe('1');
    expect(snapshot.grantsByRole.get('r-user')?.has('users')).toBe(true);
  });

  it('reuses the snapshot while the policy version is unchanged', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);

    const first = await service.current();
    const second = await service.current();

    expect(second).toBe(first);
    expect(store.readPolicy).toHaveBeenCalledTimes(1);
  });

  it('reloads and swaps the whole snapshot when the version changes', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);
    const first = await service.current();

    store.readVersion.mockResolvedValue('2');
    store.readPolicy.mockResolvedValue(EMPTY);
    const second = await service.current();

    expect(second).not.toBe(first);
    expect(second.version).toBe('2');
    expect(second.grantsByRole.size).toBe(0);
    expect(first.grantsByRole.size).toBe(1);
  });

  it('never falls back to a stale snapshot when the reload fails', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);
    await service.current();

    store.readVersion.mockResolvedValue('2');
    store.readPolicy.mockRejectedValue(new Error('connection reset'));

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
    let release: (grants: RbacPolicyData) => void = () => undefined;
    store.readPolicy.mockReturnValue(
      new Promise((resolve) => {
        release = resolve;
      }),
    );

    const pending = [service.current(), service.current(), service.current()];
    await new Promise((resolve) => setImmediate(resolve));
    release(POLICY);
    const snapshots = await Promise.all(pending);

    expect(store.readPolicy).toHaveBeenCalledTimes(1);
    expect(new Set(snapshots).size).toBe(1);
  });

  it('retries when the version moves during load and adopts the newer one', async () => {
    store.readVersion
      .mockResolvedValueOnce('4')
      .mockResolvedValueOnce('5')
      .mockResolvedValue('5');
    store.readPolicy.mockResolvedValue(POLICY);

    const snapshot = await service.current();

    expect(snapshot.version).toBe('5');
    expect(store.readPolicy).toHaveBeenCalledTimes(2);
  });

  it('gives up when the version keeps moving', async () => {
    let version = 10;
    store.readVersion.mockImplementation(() =>
      Promise.resolve(String(version++)),
    );
    store.readPolicy.mockResolvedValue(POLICY);

    await expect(service.current()).rejects.toMatchObject({
      reason: 'snapshot_unstable',
    });
  });

  it('does not let an older concurrent load replace a newer snapshot', async () => {
    let releaseOld: (grants: RbacPolicyData) => void = () => undefined;
    store.readVersion.mockResolvedValueOnce('1');
    store.readPolicy.mockReturnValueOnce(
      new Promise((resolve) => {
        releaseOld = resolve;
      }),
    );
    const oldLoad = service.current();
    await new Promise((resolve) => setImmediate(resolve));

    store.readVersion.mockResolvedValue('2');
    store.readPolicy.mockResolvedValue(EMPTY);
    const fresh = await service.current();

    store.readVersion.mockResolvedValueOnce('1');
    releaseOld(POLICY);
    await oldLoad;

    store.readVersion.mockResolvedValue('2');
    expect(await service.current()).toBe(fresh);
  });

  it('audits reloads and failures and reports readiness', async () => {
    expect(service.isLoaded()).toBe(false);
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);
    await service.current();
    expect(service.isLoaded()).toBe(true);
    expect(audit.record).toHaveBeenCalledWith('rbac.snapshot.reloaded', {
      policyVersion: '1',
    });

    store.readVersion.mockResolvedValue('2');
    store.readPolicy.mockRejectedValue(new Error('down'));
    await expect(service.current()).rejects.toBeInstanceOf(
      RbacPolicyUnavailableError,
    );
    expect(audit.record).toHaveBeenCalledWith('rbac.snapshot.reload_failed', {
      reason: 'store_failure',
    });
  });

  it('rejects a snapshot whose links are invalid', async () => {
    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue({ ...POLICY, roleIds: [] });
    await expect(service.current()).rejects.toMatchObject({
      reason: 'invalid_policy',
    });
  });

  it('swaps to an older version after a database restore', async () => {
    store.readVersion.mockResolvedValue('5');
    store.readPolicy.mockResolvedValue(POLICY);
    const restored = await service.current();
    expect(restored.version).toBe('5');

    store.readVersion.mockResolvedValue('3');
    store.readPolicy.mockResolvedValue(EMPTY);
    const rolledBack = await service.current();

    expect(rolledBack.version).toBe('3');
    expect(rolledBack.grantsByRole.size).toBe(0);
    expect(await service.current()).toBe(rolledBack);
  });

  it('audits the first failure and then at most once per interval while failing', async () => {
    let now = 1_000_000;
    jest.spyOn(Date, 'now').mockImplementation(() => now);
    store.readVersion.mockRejectedValue(new Error('down'));
    const failures = () =>
      audit.record.mock.calls.filter(
        ([event]) => event === 'rbac.snapshot.reload_failed',
      ).length;

    for (let i = 0; i < 5; i += 1) {
      await expect(service.current()).rejects.toBeInstanceOf(
        RbacPolicyUnavailableError,
      );
    }
    expect(failures()).toBe(1);

    now += SNAPSHOT_FAILURE_AUDIT_INTERVAL_MS;
    await expect(service.current()).rejects.toBeDefined();
    expect(failures()).toBe(2);

    store.readVersion.mockResolvedValue('1');
    store.readPolicy.mockResolvedValue(POLICY);
    await service.current();
    store.readVersion.mockRejectedValue(new Error('down again'));
    await expect(service.current()).rejects.toBeDefined();
    expect(failures()).toBe(3);
    jest.restoreAllMocks();
  });
});
