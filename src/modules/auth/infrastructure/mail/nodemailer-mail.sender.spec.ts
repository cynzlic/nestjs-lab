import { ConfigService } from '@nestjs/config';
import * as nodemailer from 'nodemailer';
import { NodemailerMailSender } from './nodemailer-mail.sender';
import {
  MAIL_ERRORS,
  registrationMailTemplates,
  VERIFY_LINK_PATH,
} from './registration-mail.templates';
import { MAIL_DEFAULTS, MAIL_ENV_KEYS } from './mail.constants';
type MailPayload = {
  from: string;
  to: string;
  subject: string;
  text: string;
};

const sendMailMock = jest.fn<Promise<unknown>, [MailPayload]>();

jest.mock('nodemailer');

describe('NodemailerMailSender', () => {
  const createTransportMock = nodemailer.createTransport as jest.Mock;

  let configValues: Record<string, string | number> = {};

  const configService = {
    getOrThrow: jest.fn((key: string, defaultValue?: unknown) => {
      if (key in configValues && configValues[key] !== undefined) {
        return configValues[key];
      }
      if (defaultValue !== undefined) {
        return defaultValue;
      }
      throw new Error(`Missing config key: ${key}`);
    }),
  } as unknown as ConfigService;

  let sender: NodemailerMailSender;

  beforeEach(() => {
    jest.clearAllMocks();
    configValues = {
      [MAIL_ENV_KEYS.from]: 'noreply@example.local',
      [MAIL_ENV_KEYS.publicUrl]: 'http://localhost:3000',
      [MAIL_ENV_KEYS.smtpHost]: 'localhost',
      [MAIL_ENV_KEYS.smtpPort]: 1025,
    };

    sendMailMock.mockResolvedValue({ messageId: 'msg-1' });
    createTransportMock.mockReturnValue({ sendMail: sendMailMock });

    sender = new NodemailerMailSender(configService);
  });

  it('creates transport with configured host, port and MAIL_DEFAULTS.smtpSecure', () => {
    expect(createTransportMock).toHaveBeenCalledWith({
      host: 'localhost',
      port: 1025,
      secure: MAIL_DEFAULTS.smtpSecure,
    });
  });

  it('falls back to MAIL_DEFAULTS when env keys are omitted', () => {
    configValues = {};
    const defaultSender = new NodemailerMailSender(configService);

    expect(createTransportMock).toHaveBeenLastCalledWith({
      host: MAIL_DEFAULTS.smtpHost,
      port: MAIL_DEFAULTS.smtpPort,
      secure: MAIL_DEFAULTS.smtpSecure,
    });
    expect(defaultSender).toBeDefined();
  });

  it('sends verification code email using registrationMailTemplates', async () => {
    const code = '482910';
    const expectedMail = registrationMailTemplates.verificationCode(code);

    await sender.sendVerificationCode({
      to: 'user@example.com',
      code,
      attemptId: '550e8400-e29b-41d4-a716-446655440000',
    });

    expect(sendMailMock).toHaveBeenCalledWith({
      from: 'noreply@example.local',
      to: 'user@example.com',
      subject: expectedMail.subject,
      text: expectedMail.text,
    });
    expect(sendMailMock.mock.calls[0][0].text).toContain(code);
  });

  it('sends verification link email with endpoint and token', async () => {
    const token = 'A'.repeat(43);
    const expectedEndpoint = `http://localhost:3000${VERIFY_LINK_PATH}`;
    const expectedMail = registrationMailTemplates.verificationLink(
      expectedEndpoint,
      token,
    );

    await sender.sendVerificationLink({
      to: 'user@example.com',
      token,
    });

    expect(sendMailMock).toHaveBeenCalledWith({
      from: 'noreply@example.local',
      to: 'user@example.com',
      subject: expectedMail.subject,
      text: expectedMail.text,
    });
  });

  it('throws ServiceUnavailableException with MAIL_ERRORS.deliveryFailed when sendMail rejects', async () => {
    sendMailMock.mockRejectedValueOnce(new Error('SMTP error'));

    await expect(
      sender.sendVerificationCode({
        to: 'user@example.com',
        code: '123456',
        attemptId: '550e8400-e29b-41d4-a716-446655440000',
      }),
    ).rejects.toMatchObject({
      status: 503,
      response: MAIL_ERRORS.deliveryFailed,
    });
  });
});
