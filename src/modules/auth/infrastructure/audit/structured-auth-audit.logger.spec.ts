import { Logger } from '@nestjs/common';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { AUTH_AUDIT_EVENTS } from '@auth/application/ports/auth-audit.port';
import { StructuredAuthAuditLogger } from './structured-auth-audit.logger';

describe('StructuredAuthAuditLogger', () => {
  let lines: string[];
  let audit: StructuredAuthAuditLogger;

  beforeEach(() => {
    lines = [];
    jest
      .spyOn(Logger.prototype, 'log')
      .mockImplementation((message: unknown) => {
        lines.push(String(message));
      });
    audit = new StructuredAuthAuditLogger(makeConfig());
  });

  afterEach(() => jest.restoreAllMocks());

  it('writes one JSON line with the event name and the given fields', () => {
    audit.record(AUTH_AUDIT_EVENTS.ACCESS_DENIED, {
      category: 'expired',
      userId: 'user-1',
      ip: '203.0.113.7',
    });

    expect(JSON.parse(lines[0])).toEqual({
      event: 'auth.access.denied',
      category: 'expired',
      userId: 'user-1',
      ip: '203.0.113.7',
    });
  });

  it('replaces the email with a keyed one-way alias', () => {
    audit.record(AUTH_AUDIT_EVENTS.ACCESS_DENIED, {
      email: 'Victim@Example.com',
    });

    expect(lines[0]).not.toMatch(/victim/i);
    const logged = JSON.parse(lines[0]) as Record<string, unknown>;
    expect(logged.email).toBeUndefined();
    expect(logged.emailAlias).toMatch(/^[0-9a-f]{32}$/);
  });

  it('gives the same address the same alias so attacks can be correlated', () => {
    expect(audit.aliasEmail(' a@example.com ')).toBe(
      audit.aliasEmail('A@EXAMPLE.COM'),
    );
    expect(audit.aliasEmail('a@example.com')).not.toBe(
      audit.aliasEmail('b@example.com'),
    );
  });

  it('derives aliases from the configured key (not a plain hash)', () => {
    const other = new StructuredAuthAuditLogger(
      makeConfig({
        LOGIN_CHALLENGE_HMAC_KEY: 'Pp9Oo8Ii7Uu6Yy5Tt4Rr3Ee2Ww1Qq0-other-key',
      }),
    );
    expect(other.aliasEmail('a@example.com')).not.toBe(
      audit.aliasEmail('a@example.com'),
    );
  });

  it('drops properties outside the allowed field set', () => {
    const smuggled = {
      userId: 'user-1',
      password: 'Secret pass 1',
      token: 'eyJhbGciOi.payload.sig',
      body: { password: 'x' },
      headers: { cookie: 'access_token=abc' },
    };
    audit.record(AUTH_AUDIT_EVENTS.ACCESS_DENIED, smuggled);

    expect(JSON.parse(lines[0])).toEqual({
      event: 'auth.access.denied',
      userId: 'user-1',
    });
  });
});
