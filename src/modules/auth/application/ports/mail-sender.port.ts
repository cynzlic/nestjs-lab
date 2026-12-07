export const MAIL_SENDER_PORT = Symbol('MAIL_SENDER_PORT');

export interface MailSenderPort {
  sendVerificationCode(params: {
    to: string;
    code: string;
    attemptId: string;
  }): Promise<void>;

  sendVerificationLink(params: { to: string; token: string }): Promise<void>;
}
