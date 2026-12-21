import type { ValueOf } from '@/common/types';
import {
  parsePermissionAction,
  type PermissionAction,
} from '@/modules/rbac/domain/policies/permission.policy';

export interface ReceiptDeclaration {
  readonly header: string;
  readonly verifier: string;
}

export interface OperationDeclaration {
  readonly name: string;
  readonly public?: boolean;
  readonly permission?: string;
  readonly receipt?: ReceiptDeclaration;
  readonly critical?: boolean;
}

export interface PublicOperation {
  readonly kind: 'public';
  readonly name: string;
}

export interface ProtectedOperation {
  readonly kind: 'protected';
  readonly name: string;
  readonly required: PermissionAction;
  readonly critical: boolean;
}

export interface ReceiptOperation {
  readonly kind: 'receipt';
  readonly name: string;
  readonly receipt: ReceiptDeclaration;
  readonly fallback: PermissionAction | null;
  readonly critical: boolean;
}

export type ResolvedOperation =
  | PublicOperation
  | ProtectedOperation
  | ReceiptOperation;

export const DECLARATION_DEFECTS = {
  MISSING: 'missing',
  CLASS_LEVEL: 'class_level',
  MALFORMED: 'malformed',
  INVALID_NAME: 'invalid_name',
  CONFLICTING: 'conflicting',
  EMPTY: 'empty',
  INVALID_PERMISSION: 'invalid_permission',
  INVALID_RECEIPT: 'invalid_receipt',
  UNKNOWN_RECEIPT_VERIFIER: 'unknown_receipt_verifier',
  DUPLICATE_NAME: 'duplicate_name',
} as const;

export type DeclarationDefect = ValueOf<typeof DECLARATION_DEFECTS>;

export type DeclarationResolution =
  | { readonly ok: true; readonly operation: ResolvedOperation }
  | { readonly ok: false; readonly defect: DeclarationDefect };

const OPERATION_NAME = /^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$/;
const MAX_OPERATION_NAME = 128;
const RECEIPT_HEADER = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const RESERVED_HEADERS = new Set([
  'authorization',
  'cookie',
  'origin',
  'host',
  'x-csrf-protection',
]);
const DECLARATION_KEYS = new Set([
  'name',
  'public',
  'permission',
  'receipt',
  'critical',
]);

function defect(value: DeclarationDefect): DeclarationResolution {
  return { ok: false, defect: value };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isOperationName(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length <= MAX_OPERATION_NAME &&
    OPERATION_NAME.test(value)
  );
}

function isReceiptDeclaration(value: unknown): value is ReceiptDeclaration {
  return (
    isRecord(value) &&
    Object.keys(value).every((key) => key === 'header' || key === 'verifier') &&
    typeof value.header === 'string' &&
    RECEIPT_HEADER.test(value.header) &&
    !RESERVED_HEADERS.has(value.header.toLowerCase()) &&
    isOperationName(value.verifier)
  );
}

function hasValidShape(raw: Record<string, unknown>): boolean {
  return (
    Object.keys(raw).every((key) => DECLARATION_KEYS.has(key)) &&
    (raw.public === undefined || typeof raw.public === 'boolean') &&
    (raw.critical === undefined || typeof raw.critical === 'boolean')
  );
}

export function resolveDeclaration(
  raw: unknown,
  knownVerifiers: ReadonlySet<string>,
): DeclarationResolution {
  if (raw === undefined) {
    return defect(DECLARATION_DEFECTS.MISSING);
  }
  if (!isRecord(raw) || !hasValidShape(raw)) {
    return defect(DECLARATION_DEFECTS.MALFORMED);
  }
  if (!isOperationName(raw.name)) {
    return defect(DECLARATION_DEFECTS.INVALID_NAME);
  }
  const hasPermission = raw.permission !== undefined;
  const hasReceipt = raw.receipt !== undefined;

  if (raw.public === true) {
    return hasPermission || hasReceipt || raw.critical !== undefined
      ? defect(DECLARATION_DEFECTS.CONFLICTING)
      : { ok: true, operation: { kind: 'public', name: raw.name } };
  }
  if (!hasPermission && !hasReceipt) {
    return defect(DECLARATION_DEFECTS.EMPTY);
  }

  const required = hasPermission ? parsePermissionAction(raw.permission) : null;
  if (hasPermission && required === null) {
    return defect(DECLARATION_DEFECTS.INVALID_PERMISSION);
  }
  const critical = raw.critical === true;

  if (!hasReceipt) {
    return {
      ok: true,
      operation: {
        kind: 'protected',
        name: raw.name,
        required: required as PermissionAction,
        critical,
      },
    };
  }
  if (!isReceiptDeclaration(raw.receipt)) {
    return defect(DECLARATION_DEFECTS.INVALID_RECEIPT);
  }
  if (!knownVerifiers.has(raw.receipt.verifier)) {
    return defect(DECLARATION_DEFECTS.UNKNOWN_RECEIPT_VERIFIER);
  }
  return {
    ok: true,
    operation: {
      kind: 'receipt',
      name: raw.name,
      receipt: { header: raw.receipt.header, verifier: raw.receipt.verifier },
      fallback: required,
      critical,
    },
  };
}
