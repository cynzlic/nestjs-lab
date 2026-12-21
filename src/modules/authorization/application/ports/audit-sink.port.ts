export const AUDIT_SINK_PORT = Symbol('AUDIT_SINK_PORT');

export interface AuditSinkPort {
  write(line: string): void;
}
