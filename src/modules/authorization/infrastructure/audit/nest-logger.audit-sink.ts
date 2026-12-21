import { Injectable, Logger } from '@nestjs/common';
import type { AuditSinkPort } from '@/modules/authorization/application/ports/audit-sink.port';

@Injectable()
export class NestLoggerAuditSink implements AuditSinkPort {
  private readonly logger = new Logger('AuthorizationAudit');

  write(line: string): void {
    this.logger.log(line);
  }
}
