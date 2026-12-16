import {
  VERIFICATION_METHODS,
  type VerificationMethod,
} from '@auth/domain/entities/verification-attempt.entity';

export class ConfirmLoginCommand {
  private constructor(
    public readonly attemptId: string,
    public readonly secret: string,
    public readonly method: VerificationMethod,
    public readonly ip?: string,
  ) {}

  static withCode(attemptId: string, code: string, ip?: string) {
    return new ConfirmLoginCommand(
      attemptId,
      code,
      VERIFICATION_METHODS.OTP,
      ip,
    );
  }

  static withMagicLinkToken(token: string, ip?: string) {
    const separator = token.indexOf('.');
    return new ConfirmLoginCommand(
      token.slice(0, separator),
      token.slice(separator + 1),
      VERIFICATION_METHODS.MAGIC_LINK,
      ip,
    );
  }
}
