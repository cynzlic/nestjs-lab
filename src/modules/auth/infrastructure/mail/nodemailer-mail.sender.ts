import { Injectable } from '@nestjs/common';
import { ConfigService } from '@/core/config/config.service';
import * as nodemailer from 'nodemailer';
import type {
  MailSenderPort,
  VerificationCodeMail,
  VerificationLinkMail,
} from '@auth/application/ports/mail-sender.port';
import { MailDeliveryFailedError } from '@auth/domain/errors/auth.errors';
import {
  registrationMailTemplates,
  CONFIRM_PATH,
} from './registration-mail.templates';
import { MAIL_DEFAULTS, MAIL_ENV_KEYS } from './mail.constants';
import { loginMailTemplates } from './login-mail.templates';
import type {
  LoginCodeMail,
  LoginLinkMail,
  LoginMailSenderPort,
} from '@auth/application/ports/login-mail-sender.port';

@Injectable()
export class NodemailerMailSender
  implements MailSenderPort, LoginMailSenderPort
{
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

  async sendVerificationCode({
    to,
    code,
  }: VerificationCodeMail): Promise<void> {
    await this.send({
      to,
      ...registrationMailTemplates.verificationCode(code),
    });
  }

  async sendVerificationLink({
    to,
    token,
  }: VerificationLinkMail): Promise<void> {
    const endpoint = `${this.publicUrl}${CONFIRM_PATH}`;
    await this.send({
      to,
      ...registrationMailTemplates.verificationLink(endpoint, token),
    });
  }

  async sendLoginCode({ to, code }: LoginCodeMail): Promise<void> {
    await this.send({ to, ...loginMailTemplates.loginCode(code) });
  }

  async sendLoginLink({ to, token }: LoginLinkMail): Promise<void> {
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
