import { makeConfig } from '@auth/testing/auth-config.fixture';
import { LoginChallengeEntity } from '../entities/login-challenge.entity';
import { LoginChallengePolicy } from './login-challenge.policy';

const SENT = new Date('2026-12-11T12:00:00Z');

function challenge(attempts = 0): LoginChallengeEntity {
  return Object.assign(new LoginChallengeEntity(), {
    lastSentAt: SENT,
    attempts,
  });
}

function after(seconds: number): Date {
  return new Date(SENT.getTime() + seconds * 1000);
}

describe('LoginChallengePolicy', () => {
  const policy = new LoginChallengePolicy(makeConfig());

  it('exposes the spec constants', () => {
    expect(policy.ttlSec).toBe(600);
    expect(policy.resendCooldownSec).toBe(60);
    expect(policy.maxOtpAttempts).toBe(5);
  });

  it('expires exactly 10 minutes after last_sent_at', () => {
    expect(policy.isExpired(challenge(), after(599))).toBe(false);
    expect(policy.isExpired(challenge(), after(600))).toBe(true);
  });

  it('counts the resend cooldown down from last_sent_at', () => {
    expect(policy.secondsUntilResend(challenge(), after(0))).toBe(60);
    expect(policy.secondsUntilResend(challenge(), after(59.2))).toBe(1);
    expect(policy.secondsUntilResend(challenge(), after(60))).toBe(0);
  });

  it('treats the 5th failure as exhausting', () => {
    expect(policy.isExhaustedAfterFailure(challenge(4))).toBe(false);
    expect(policy.isExhaustedAfterFailure(challenge(5))).toBe(true);
  });

  it.each([
    [
      { LOGIN_EMAIL_CONFIRMATION_ENABLED: true },
      { enabled: true, method: 'otp' },
    ],
    [
      { LOGIN_EMAIL_CONFIRMATION_ENABLED: 'true' },
      { enabled: true, method: 'otp' },
    ],
    [
      { LOGIN_EMAIL_CONFIRMATION_ENABLED: false },
      { enabled: false, method: 'otp' },
    ],
    [
      {
        LOGIN_EMAIL_CONFIRMATION_ENABLED: true,
        LOGIN_EMAIL_CONFIRMATION_METHOD: 'magic_link',
      },
      { enabled: true, method: 'magic_link' },
    ],
  ])('reads login settings %p as %p', (overrides, expected) => {
    expect(
      new LoginChallengePolicy(makeConfig(overrides)).currentSettings(),
    ).toEqual(expected);
  });

  it('is independent from the registration confirmation flag', () => {
    const settings = new LoginChallengePolicy(
      makeConfig({
        REGISTRATION_CONFIRMATION_REQUIRED: true,
        LOGIN_EMAIL_CONFIRMATION_ENABLED: false,
      }),
    ).currentSettings();
    expect(settings.enabled).toBe(false);
  });
});
