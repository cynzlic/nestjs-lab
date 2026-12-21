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

@Injectable()
export class InMemoryUserReadLimiter implements UserReadLimiterPort {
  private readonly hits = new Map<string, number[]>();
  private readonly windowMs = READ_RATE_WINDOW_SEC * 1000;
  private lastSweepAt = 0;

  get trackedKeys(): number {
    return this.hits.size;
  }

  consume(
    actorUserId: string,
    scope: ReadScope,
    now: Date = new Date(),
  ): ReadLimitDecision {
    this.sweepIfDue(now);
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
    return { allowed: true };
  }

  private recent(key: string, now: Date): number[] {
    const cutoff = now.getTime() - this.windowMs;
    return (this.hits.get(key) ?? []).filter((at) => at > cutoff);
  }

  private sweepIfDue(now: Date): void {
    if (now.getTime() - this.lastSweepAt < this.windowMs) {
      return;
    }
    this.lastSweepAt = now.getTime();
    this.sweep(now);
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
