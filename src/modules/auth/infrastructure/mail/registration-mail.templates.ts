export const VERIFY_LINK_PATH = '/auth/register/verify-link';

export const MAIL_ERRORS = {
  deliveryFailed: {
    code: 'MAIL_DELIVERY_FAILED',
    message: 'Failed to send a confirmation email. Please try again later.',
  },
} as const;

export const registrationMailTemplates = {
  verificationCode(code: string) {
    return {
      subject: 'Registration code',
      text: [`Your registration code: ${code}`].join('\n'),
    };
  },

  verificationLink(endpoint: string, token: string) {
    return {
      subject: 'Confirm your registration',
      text: [
        `Send a POST request to ${endpoint} to activate your account`,
        `Тело запроса (JSON): { "token": "${token}" }`,
      ].join('\n'),
    };
  },
};
