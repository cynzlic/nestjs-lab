import {
  DECLARATION_DEFECTS,
  isOperationName,
  resolveDeclaration,
} from './operation-declaration.policy';

const VERIFIERS = new Set(['deletion']);
const resolve = (raw: unknown) => resolveDeclaration(raw, VERIFIERS);
const defectOf = (raw: unknown) => {
  const result = resolve(raw);
  return result.ok ? null : result.defect;
};

describe('operation declaration policy', () => {
  it('resolves a public operation', () => {
    expect(resolve({ name: 'auth.login', public: true })).toEqual({
      ok: true,
      operation: { kind: 'public', name: 'auth.login' },
    });
  });

  it('resolves a protected permission@action operation', () => {
    expect(
      resolve({
        name: 'users.delete',
        permission: 'users@delete',
        critical: true,
      }),
    ).toEqual({
      ok: true,
      operation: {
        kind: 'protected',
        name: 'users.delete',
        required: { permission: 'users', action: 'delete' },
        critical: true,
      },
    });
  });

  it('resolves a receipt operation with a fallback pair', () => {
    expect(
      resolve({
        name: 'users.delete_self',
        permission: 'users@delete',
        receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
      }),
    ).toEqual({
      ok: true,
      operation: {
        kind: 'receipt',
        name: 'users.delete_self',
        receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
        fallback: { permission: 'users', action: 'delete' },
        critical: false,
      },
    });
  });

  it('resolves a receipt-only operation without fallback', () => {
    const result = resolve({
      name: 'users.purge',
      receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
    });
    expect(result.ok && result.operation).toMatchObject({
      kind: 'receipt',
      fallback: null,
    });
  });

  it.each([
    ['missing declaration', undefined, DECLARATION_DEFECTS.MISSING],
    ['null declaration', null, DECLARATION_DEFECTS.MALFORMED],
    ['array declaration', [], DECLARATION_DEFECTS.MALFORMED],
    [
      'unknown key',
      { name: 'a', public: true, roles: ['admin'] },
      DECLARATION_DEFECTS.MALFORMED,
    ],
    [
      'non-boolean public',
      { name: 'a', public: 'true' },
      DECLARATION_DEFECTS.MALFORMED,
    ],
    [
      'non-boolean critical',
      { name: 'a', permission: 'a@b', critical: 1 },
      DECLARATION_DEFECTS.MALFORMED,
    ],
    ['missing name', { public: true }, DECLARATION_DEFECTS.INVALID_NAME],
    [
      'bad name',
      { name: 'Auth Login', public: true },
      DECLARATION_DEFECTS.INVALID_NAME,
    ],
    [
      'public + permission',
      { name: 'a', public: true, permission: 'a@b' },
      DECLARATION_DEFECTS.CONFLICTING,
    ],
    [
      'public + receipt',
      {
        name: 'a',
        public: true,
        receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
      },
      DECLARATION_DEFECTS.CONFLICTING,
    ],
    [
      'public + critical',
      { name: 'a', public: true, critical: false },
      DECLARATION_DEFECTS.CONFLICTING,
    ],
    ['nothing declared', { name: 'a' }, DECLARATION_DEFECTS.EMPTY],
    [
      'public false only',
      { name: 'a', public: false },
      DECLARATION_DEFECTS.EMPTY,
    ],
    [
      'malformed pair',
      { name: 'a', permission: 'users' },
      DECLARATION_DEFECTS.INVALID_PERMISSION,
    ],
    [
      'wildcard pair',
      { name: 'a', permission: '*@*' },
      DECLARATION_DEFECTS.INVALID_PERMISSION,
    ],
    [
      'reserved receipt header',
      { name: 'a', receipt: { header: 'Authorization', verifier: 'deletion' } },
      DECLARATION_DEFECTS.INVALID_RECEIPT,
    ],
    [
      'cookie as receipt header',
      { name: 'a', receipt: { header: 'cookie', verifier: 'deletion' } },
      DECLARATION_DEFECTS.INVALID_RECEIPT,
    ],
    [
      'receipt with extra keys',
      { name: 'a', receipt: { header: 'X-R', verifier: 'deletion', ttl: 1 } },
      DECLARATION_DEFECTS.INVALID_RECEIPT,
    ],
    [
      'receipt as string',
      { name: 'a', receipt: 'Deletion-Receipt' },
      DECLARATION_DEFECTS.INVALID_RECEIPT,
    ],
    [
      'unknown verifier',
      { name: 'a', receipt: { header: 'Deletion-Receipt', verifier: 'ghost' } },
      DECLARATION_DEFECTS.UNKNOWN_RECEIPT_VERIFIER,
    ],
  ])('flags %s', (_label, raw, expected) => {
    expect(defectOf(raw)).toBe(expected);
  });

  it('bounds operation names', () => {
    expect(isOperationName('a.b_c.d')).toBe(true);
    expect(isOperationName(`a${'b'.repeat(128)}`)).toBe(false);
    expect(isOperationName('a..b')).toBe(false);
  });
});
