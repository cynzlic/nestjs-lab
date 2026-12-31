export const CONFIRM_PATH = '/auth/register/confirm';

export const registrationMailTemplates = {
  verificationCode(code: string) {
    return {
      subject: 'Registration code',
      text: `Your registration code: ${code}`,
    };
  },

  verificationLink(endpoint: string, token: string) {
    return {
      subject: 'Confirm your registration',
      text: [
        `Send a POST request to ${endpoint} to activate your account.`,
        `Request body (JSON): { "token": "${token}" }`,
      ].join('\n'),
    };
  },
};
