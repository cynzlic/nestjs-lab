export const RECEIPT_VERIFIERS = Symbol('RECEIPT_VERIFIERS');

export interface ReceiptVerificationContext {
  readonly requestId: string;
  readonly operation: string;
}

export type ReceiptVerification =
  | { readonly ok: true; readonly subjectId: string }
  | { readonly ok: false };

export interface ReceiptVerifierPort {
  verify(
    receipt: string,
    context: ReceiptVerificationContext,
  ): Promise<ReceiptVerification>;
}

export type ReceiptVerifierRegistry = ReadonlyMap<string, ReceiptVerifierPort>;
