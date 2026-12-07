import { Injectable, ServiceUnavailableException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import * as nodemailer from 'nodemailer';
import { MailSenderPort } from '@auth/application/ports/mail-sender.port';
import {
  MAIL_ERRORS,
  registrationMailTemplates,
  VERIFY_LINK_PATH,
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

  async sendVerificationCode(params: {
    to: string;
    code: string;
    attemptId: string;
  }): Promise<void> {
    const mail = registrationMailTemplates.verificationCode(params.code);
    await this.send({ to: params.to, ...mail });
  }

  async sendVerificationLink(params: {
    to: string;
    token: string;
  }): Promise<void> {
    const endpoint = `${this.publicUrl}${VERIFY_LINK_PATH}`;
    const mail = registrationMailTemplates.verificationLink(
      endpoint,
      params.token,
    );
    await this.send({ to: params.to, ...mail });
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
      throw new ServiceUnavailableException(MAIL_ERRORS.deliveryFailed);
    }
  }
}
