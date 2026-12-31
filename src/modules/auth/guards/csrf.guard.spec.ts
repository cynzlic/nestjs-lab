import type { ExecutionContext } from '@nestjs/common';
import { makeConfig } from '@auth/testing/auth-config.fixture';
import { CsrfRejectedError } from '@auth/shared/auth.errors';
import { CsrfGuard } from './csrf.guard';
import type { AuthAuditLogger } from '@auth/shared/auth-audit.logger';

function contextFor(
  method: string,
  headers: Record<string, string>,
): ExecutionContext {
  const request = { method, headers, ip: '198.51.100.4' };
  return {
    switchToHttp: () => ({ getRequest: () => request }),
  } as unknown as ExecutionContext;
}

describe('CsrfGuard', () => {
  const audit = { record: jest.fn() };
  const guard = new CsrfGuard(
    makeConfig(),
    audit as unknown as AuthAuditLogger,
  );

  beforeEach(() => audit.record.mockClear());

  it.each(['GET', 'HEAD', 'OPTIONS'])('lets safe %s requests through', (m) => {
    expect(
      guard.canActivate(contextFor(m, { origin: 'https://evil.example' })),
    ).toBe(true);
  });

  it('allows a same-origin POST without the custom header', () => {
    expect(
      guard.canActivate(
        contextFor('POST', { origin: 'https://api.test.local' }),
      ),
    ).toBe(true);
  });

  it('allows a trusted cross-origin POST carrying X-CSRF-Protection: 1', () => {
    expect(
      guard.canActivate(
        contextFor('POST', {
          origin: 'https://app.trusted.test',
          'x-csrf-protection': '1',
        }),
      ),
    ).toBe(true);
  });

  it.each([
    ['trusted origin without header', { origin: 'https://app.trusted.test' }],
    [
      'trusted origin with wrong header value',
      { origin: 'https://app.trusted.test', 'x-csrf-protection': 'true' },
    ],
    [
      'untrusted origin even with the header',
      { origin: 'https://evil.example', 'x-csrf-protection': '1' },
    ],
    [
      'origin that only prefixes a trusted one',
      {
        origin: 'https://app.trusted.test.evil.example',
        'x-csrf-protection': '1',
      },
    ],
    ['opaque null origin', { origin: 'null', 'x-csrf-protection': '1' }],
    [
      'cross-site request with Origin stripped',
      { 'sec-fetch-site': 'cross-site' },
    ],
  ])('rejects %s with csrf_rejected and audits it', (_label, headers) => {
    expect(() => guard.canActivate(contextFor('POST', headers))).toThrow(
      CsrfRejectedError,
    );
    expect(audit.record).toHaveBeenCalledWith('auth.csrf.rejected', {
      ip: '198.51.100.4',
    });
  });

  it('allows non-browser clients that send neither Origin nor Sec-Fetch-Site', () => {
    expect(guard.canActivate(contextFor('POST', {}))).toBe(true);
  });

  it('allows a same-origin browser request without Origin', () => {
    expect(
      guard.canActivate(
        contextFor('POST', { 'sec-fetch-site': 'same-origin' }),
      ),
    ).toBe(true);
  });
});
