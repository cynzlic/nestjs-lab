import { Logger } from '@nestjs/common';
import { AuditChannelHealthService } from '@/modules/authorization/application/services/audit-channel-health.service';
import type { AuthorizationAuditFields } from '@/modules/authorization/application/ports/authorization-audit.port';
import { NestLoggerAuditSink } from './nest-logger.audit-sink';
import {
  StructuredAuthorizationAuditLogger,
  sanitizeAuditValue,
} from './structured-authorization-audit.logger';

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1MSJ9.c2lnbmF0dXJlc2lnbmF0dXJl';

describe('StructuredAuthorizationAuditLogger', () => {
  const write = jest.fn<void, [string]>();
  let health: AuditChannelHealthService;
  let logger: StructuredAuthorizationAuditLogger;

  const lastLine = () =>
    JSON.parse(write.mock.calls.at(-1)?.[0] as string) as Record<
      string,
      unknown
    >;

  beforeEach(() => {
    write.mockReset();
    health = new AuditChannelHealthService();
    logger = new StructuredAuthorizationAuditLogger({ write }, health);
  });

  it('writes the RBAC decision fields as one JSON line', () => {
    logger.record('authz.permission.denied', {
      requestId: 'req-1',
      actorUserId: 'u1',
      operation: 'users.delete',
      permission: 'users',
      action: 'delete',
      policyVersion: '4',
      decision: 'deny',
    });
    expect(lastLine()).toEqual({
      event: 'authz.permission.denied',
      requestId: 'req-1',
      actorUserId: 'u1',
      operation: 'users.delete',
      permission: 'users',
      action: 'delete',
      policyVersion: '4',
      decision: 'deny',
    });
  });

  it('drops fields outside the whitelist', () => {
    const smuggled = {
      requestId: 'req-1',
      cookie: 'access_token=abc',
      password: 'hunter2',
      roles: ['admin'],
      body: { a: 1 },
    } as unknown as AuthorizationAuditFields;

    logger.record('authz.session.rejected', smuggled);

    expect(lastLine()).toEqual({
      event: 'authz.session.rejected',
      requestId: 'req-1',
    });
  });

  it('redacts token-shaped values and strips control characters', () => {
    logger.record('authz.unavailable', {
      requestId: JWT,
      operation: 'x\n{"event":"forged"}',
    });
    const line = lastLine();
    expect(line.requestId).toBe('[redacted]');
    expect(line.operation).toBe('x{"event":"forged"}');
    expect(write.mock.calls[0][0]).not.toContain('\n');
  });

  it('truncates long values', () => {
    expect(sanitizeAuditValue('a'.repeat(500))).toHaveLength(128);
  });

  it('keeps serving and marks the channel unhealthy when the sink throws', () => {
    const fallback = jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation(() => undefined);
    write.mockImplementation(() => {
      throw new Error('disk full');
    });

    expect(() =>
      logger.record('authz.permission.allowed', { requestId: 'r' }),
    ).not.toThrow();
    expect(health.isHealthy()).toBe(false);
    expect(fallback).toHaveBeenCalledWith(
      'audit sink write failed event=authz.permission.allowed',
    );
    expect(write).toHaveBeenCalledTimes(1);

    write.mockReset();
    logger.record('authz.permission.allowed', { requestId: 'r' });
    expect(health.isHealthy()).toBe(true);
    fallback.mockRestore();
  });

  it('survives a failing fallback logger', () => {
    const fallback = jest
      .spyOn(Logger.prototype, 'error')
      .mockImplementation(() => {
        throw new Error('stderr closed');
      });
    write.mockImplementation(() => {
      throw new Error('disk full');
    });
    expect(() => logger.record('authz.unavailable')).not.toThrow();
    fallback.mockRestore();
  });
});

describe('NestLoggerAuditSink', () => {
  it('writes lines through the Nest logger', () => {
    const log = jest
      .spyOn(Logger.prototype, 'log')
      .mockImplementation(() => undefined);
    new NestLoggerAuditSink().write('{"event":"x"}');
    expect(log).toHaveBeenCalledWith('{"event":"x"}');
    log.mockRestore();
  });
});
