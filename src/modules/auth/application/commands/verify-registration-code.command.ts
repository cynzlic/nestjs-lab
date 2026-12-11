export class VerifyRegistrationCodeCommand {
  constructor(
    public readonly attemptId: string,
    public readonly code: string,
  ) {}
}
