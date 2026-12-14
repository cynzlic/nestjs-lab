export class ResendLoginChallengeCommand {
  constructor(
    public readonly attemptId: string,
    public readonly ip?: string,
  ) {}
}
