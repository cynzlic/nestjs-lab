import { Injectable } from '@nestjs/common';

@Injectable()
export class AuditChannelHealthService {
  private consecutiveFailures = 0;

  markSuccess(): void {
    this.consecutiveFailures = 0;
  }

  markFailure(): void {
    this.consecutiveFailures += 1;
  }

  isHealthy(): boolean {
    return this.consecutiveFailures === 0;
  }

  failures(): number {
    return this.consecutiveFailures;
  }
}
