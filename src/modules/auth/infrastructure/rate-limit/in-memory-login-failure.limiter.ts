import { Injectable } from '@nestjs/common';
import { createHash } from 'crypto';
import type { LoginFailureLimiterPort } from '@auth/application/ports/login-failure-limiter.port';
import {
  LOGIN_FAILED_CHECKS_LIMIT,
  LOGIN_FAILED_CHECKS_WINDOW_SEC,
} from '@auth/domain/policies/rate-limit.policy';

const SWEEP_THRESHOLD = 10_000;

@Injectable()
export class InMemoryLoginFailureLimiter implements LoginFailureLimiterPort {
  private readonly failures = new Map<string, number[]>();
  private readonly windowMs = LOGIN_FAILED_CHECKS_WINDOW_SEC * 1000;

  retryAfterSeconds(email: string, ip: string, now: Date = new Date()): number {
    const recent = this.recentFailures(this.keyOf(email, ip), now);
    if (recent.length < LOGIN_FAILED_CHECKS_LIMIT) {
      return 0;
    }
    const oldestRelevant = recent[recent.length - LOGIN_FAILED_CHECKS_LIMIT];
    return Math.max(
      1,
      Math.ceil((oldestRelevant + this.windowMs - now.getTime()) / 1000),
    );
  }

  recordFailure(email: string, ip: string, now: Date = new Date()): void {
    const key = this.keyOf(email, ip);
    const recent = this.recentFailures(key, now);
    recent.push(now.getTime());
    this.failures.set(key, recent);
    if (this.failures.size > SWEEP_THRESHOLD) {
      this.sweep(now);
    }
  }

  private recentFailures(key: string, now: Date): number[] {
    const cutoff = now.getTime() - this.windowMs;
    return (this.failures.get(key) ?? []).filter((at) => at > cutoff);
  }

  private sweep(now: Date): void {
    for (const key of [...this.failures.keys()]) {
      const recent = this.recentFailures(key, now);
      if (recent.length === 0) {
        this.failures.delete(key);
      } else {
        this.failures.set(key, recent);
      }
    }
  }

  private keyOf(email: string, ip: string): string {
    return createHash('sha256')
      .update(`${email.trim().toLowerCase()}\u0000${ip}`)
      .digest('hex');
  }
}
