export const LOGIN_MAIL_SENDER_PORT = Symbol('LOGIN_MAIL_SENDER_PORT');

export interface LoginCodeMail {
  to: string;
  code: string;
}

export interface LoginLinkMail {
  to: string;
  token: string;
}

export interface LoginMailSenderPort {
  sendLoginCode(mail: LoginCodeMail): Promise<void>;
  sendLoginLink(mail: LoginLinkMail): Promise<void>;
}
