import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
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

@Injectable()
export class NodemailerMailSender implements MailSenderPort {
  private readonly transporter: nodemailer.Transporter;
  private readonly from: string;
  private readonly publicUrl: string;

  constructor(private readonly config: ConfigService) {
    this.from = this.config.getOrThrow<string>(
      MAIL_ENV_KEYS.from,
      MAIL_DEFAULTS.from,
    );
    this.publicUrl = this.config.getOrThrow<string>(
      MAIL_ENV_KEYS.publicUrl,
      MAIL_DEFAULTS.publicUrl,
    );

    this.transporter = nodemailer.createTransport({
      host: this.config.getOrThrow<string>(
        MAIL_ENV_KEYS.smtpHost,
        MAIL_DEFAULTS.smtpHost,
      ),
      port: Number(
        this.config.getOrThrow<number>(
          MAIL_ENV_KEYS.smtpPort,
          MAIL_DEFAULTS.smtpPort,
        ),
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
