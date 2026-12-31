import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/shared/verification-method';

export class LoginConfirmation {
  private constructor(
    public readonly attemptId: string,
    public readonly secret: string,
    public readonly method: VerificationMethod,
    public readonly ip?: string,
  ) {}

  static withCode(attemptId: string, code: string, ip?: string) {
    return new LoginConfirmation(attemptId, code, VERIFICATION_METHODS.OTP, ip);
  }

  static withMagicLinkToken(token: string, ip?: string) {
    const separator = token.indexOf('.');
    return new LoginConfirmation(
      token.slice(0, separator),
      token.slice(separator + 1),
      VERIFICATION_METHODS.MAGIC_LINK,
      ip,
    );
  }
}
