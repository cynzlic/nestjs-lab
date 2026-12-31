import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import * as nodemailer from 'nodemailer';
import { MailDeliveryFailedError } from '@auth/shared/auth.errors';
import {
  registrationMailTemplates,
  CONFIRM_PATH,
} from './registration-mail.templates';
import { MAIL_DEFAULTS, MAIL_ENV_KEYS } from './mail.constants';
import { loginMailTemplates } from './login-mail.templates';

export interface SecretCodeMail {
  to: string;
  code: string;
}

export interface SecretLinkMail {
  to: string;
  token: string;
}

@Injectable()
export class AuthMailer {
  private readonly transporter: nodemailer.Transporter;
  private readonly from: string;
  private readonly publicUrl: string;
  private readonly loginConfirmPageUrl: string;

  constructor(config: ConfigService) {
    this.from = config.get(MAIL_ENV_KEYS.from) ?? MAIL_DEFAULTS.from;
    this.publicUrl =
      config.get(MAIL_ENV_KEYS.publicUrl) ?? MAIL_DEFAULTS.publicUrl;
    this.loginConfirmPageUrl =
      config.get(MAIL_ENV_KEYS.loginConfirmPageUrl) ??
      MAIL_DEFAULTS.loginConfirmPageUrl;

    this.transporter = nodemailer.createTransport({
      host: config.get(MAIL_ENV_KEYS.smtpHost) ?? MAIL_DEFAULTS.smtpHost,
      port: Number(
        config.get(MAIL_ENV_KEYS.smtpPort) ?? MAIL_DEFAULTS.smtpPort,
      ),
      secure: MAIL_DEFAULTS.smtpSecure,
    });
  }

  async sendVerificationCode({ to, code }: SecretCodeMail): Promise<void> {
    await this.send({
      to,
      ...registrationMailTemplates.verificationCode(code),
    });
  }

  async sendVerificationLink({ to, token }: SecretLinkMail): Promise<void> {
    const endpoint = `${this.publicUrl}${CONFIRM_PATH}`;
    await this.send({
      to,
      ...registrationMailTemplates.verificationLink(endpoint, token),
    });
  }

  async sendLoginCode({ to, code }: SecretCodeMail): Promise<void> {
    await this.send({ to, ...loginMailTemplates.loginCode(code) });
  }

  async sendLoginLink({ to, token }: SecretLinkMail): Promise<void> {
    await this.send({
      to,
      ...loginMailTemplates.loginLink(this.loginConfirmPageUrl, token),
    });
  }

  private async send(mailOptions: {
    to: string;
    subject: string;
    text: string;
  }): Promise<void> {
    try {
      await this.transporter.sendMail({
        from: this.from,
        ...mailOptions,
      });
    } catch {
      throw new MailDeliveryFailedError();
    }
  }
}
