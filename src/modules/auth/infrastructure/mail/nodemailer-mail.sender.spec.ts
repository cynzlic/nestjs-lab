import type { ConfigService } from '@/core/config/config.service';
import * as nodemailer from 'nodemailer';
import { NodemailerMailSender } from './nodemailer-mail.sender';
import { MailDeliveryFailedError } from '../../domain/errors/auth.errors';
import {
  registrationMailTemplates,
  CONFIRM_PATH,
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
    get: jest.fn((key: string) => configValues[key]),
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

    await sender.sendVerificationCode({ to: 'user@example.com', code });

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
    const expectedEndpoint = `http://localhost:3000${CONFIRM_PATH}`;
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

  it('sends the login OTP code', async () => {
    await sender.sendLoginCode({ to: 'user@example.com', code: '004211' });

    expect(sendMailMock.mock.calls[0][0]).toMatchObject({
      to: 'user@example.com',
      subject: 'Your sign-in code',
    });
    expect(sendMailMock.mock.calls[0][0].text).toContain('004211');
  });

  it('puts the login magic-link token only in the URL fragment', async () => {
    configValues[MAIL_ENV_KEYS.loginConfirmPageUrl] =
      'https://app.example/login/confirm';
    const linkSender = new NodemailerMailSender(configService);
    const token = `0b6f3c1e-2d4a-4f5b-8c7d-9e0f1a2b3c4d.${'Q'.repeat(43)}`;

    await linkSender.sendLoginLink({ to: 'user@example.com', token });

    const { text } = sendMailMock.mock.calls[0][0];
    expect(text).toContain(`https://app.example/login/confirm#token=${token}`);
    expect(text).not.toContain(`?token=`);
  });

  it('defaults the login confirm page URL', async () => {
    await sender.sendLoginLink({ to: 'user@example.com', token: 'id.secret' });
    expect(sendMailMock.mock.calls[0][0].text).toContain(
      `${MAIL_DEFAULTS.loginConfirmPageUrl}#token=id.secret`,
    );
  });

  it('throws MailDeliveryFailedError without leaking the transport error when sendMail rejects', async () => {
    sendMailMock.mockRejectedValueOnce(new Error('SMTP error: 123456'));

    const sending = sender.sendVerificationCode({
      to: 'user@example.com',
      code: '123456',
    });

    await expect(sending).rejects.toBeInstanceOf(MailDeliveryFailedError);
    await expect(sending).rejects.not.toHaveProperty(
      'message',
      expect.stringContaining('123456'),
    );
  });
});
