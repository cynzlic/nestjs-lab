import { Injectable } from '@nestjs/common';
import type {
  ReadLimitDecision,
  UserReadLimiterPort,
} from '@/modules/users/application/ports/user-read-limiter.port';
import {
  READ_RATE_LIMITS,
  READ_RATE_WINDOW_SEC,
  type ReadScope,
} from '@/modules/users/domain/policies/user-read.policy';

const SWEEP_THRESHOLD = 10_000;

@Injectable()
export class InMemoryUserReadLimiter implements UserReadLimiterPort {
  private readonly hits = new Map<string, number[]>();
  private readonly windowMs = READ_RATE_WINDOW_SEC * 1000;

  consume(
    actorUserId: string,
    scope: ReadScope,
    now: Date = new Date(),
  ): ReadLimitDecision {
    const key = `${scope}\u0000${actorUserId}`;
    const recent = this.recent(key, now);
    const limit = READ_RATE_LIMITS[scope];
    if (recent.length >= limit) {
      this.hits.set(key, recent);
      const oldest = recent[recent.length - limit];
      return {
        allowed: false,
        retryAfterSeconds: Math.max(
          1,
          Math.ceil((oldest + this.windowMs - now.getTime()) / 1000),
        ),
      };
    }
    recent.push(now.getTime());
    this.hits.set(key, recent);
    if (this.hits.size > SWEEP_THRESHOLD) {
      this.sweep(now);
    }
    return { allowed: true };
  }

  private recent(key: string, now: Date): number[] {
    const cutoff = now.getTime() - this.windowMs;
    return (this.hits.get(key) ?? []).filter((at) => at > cutoff);
  }

  private sweep(now: Date): void {
    for (const key of [...this.hits.keys()]) {
      const recent = this.recent(key, now);
      if (recent.length === 0) {
        this.hits.delete(key);
      } else {
        this.hits.set(key, recent);
      }
    }
  }
}
