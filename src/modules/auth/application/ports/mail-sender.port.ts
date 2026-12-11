export const MAIL_SENDER_PORT = Symbol('MAIL_SENDER_PORT');

export interface VerificationCodeMail {
  to: string;
  code: string;
}

export interface VerificationLinkMail {
  to: string;
  token: string;
}

export interface MailSenderPort {
  sendVerificationCode(mail: VerificationCodeMail): Promise<void>;
  sendVerificationLink(mail: VerificationLinkMail): Promise<void>;
}
