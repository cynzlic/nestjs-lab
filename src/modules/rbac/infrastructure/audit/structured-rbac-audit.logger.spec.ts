import { Logger } from '@nestjs/common';
import {
  StructuredRbacAuditLogger,
  sanitizeRbacAuditValue,
} from './structured-rbac-audit.logger';

describe('StructuredRbacAuditLogger', () => {
  afterEach(() => jest.restoreAllMocks());

  it('writes only allow-listed, sanitized fields', () => {
    const log = jest
      .spyOn(Logger.prototype, 'log')
      .mockImplementation(() => undefined);
    new StructuredRbacAuditLogger().record('rbac.admin.mutation', {
      actorUserId: 'u1\n',
      status: 409,
      assignedUsers: Number.NaN,
      description: 'secret',
      body: { password: 'x' },
    } as never);
    expect(log).toHaveBeenCalledWith(
      JSON.stringify({
        event: 'rbac.admin.mutation',
        actorUserId: 'u1',
        status: 409,
      }),
    );
  });

  it('never throws when the logger fails', () => {
    jest.spyOn(Logger.prototype, 'log').mockImplementation(() => {
      throw new Error('sink down');
    });
    expect(() =>
      new StructuredRbacAuditLogger().record('rbac.snapshot.reloaded'),
    ).not.toThrow();
  });

  it('truncates and strips unsafe characters', () => {
    expect(sanitizeRbacAuditValue('a"b{c}'.padEnd(300, 'x'))).toHaveLength(128);
    expect(sanitizeRbacAuditValue('a"b')).toBe('ab');
  });
});
