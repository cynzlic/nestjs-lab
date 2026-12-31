export const READINESS_INDICATORS = Symbol('READINESS_INDICATORS');

export interface ReadinessStatus {
  ready: boolean;
  details?: Record<string, unknown>;
}

export interface ReadinessIndicator {
  readonly key: string;
  check(): ReadinessStatus | Promise<ReadinessStatus>;
}
