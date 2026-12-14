export const loginMailTemplates = {
  loginCode(code: string) {
    return {
      subject: 'Your sign-in code',
      text: `Your sign-in code: ${code}\nIt expires in 10 minutes.`,
    };
  },

  loginLink(confirmPageUrl: string, token: string) {
    return {
      subject: 'Sign in to your account',
      text: [
        'Open this link to finish signing in:',
        `${confirmPageUrl}#token=${token}`,
        'It expires in 10 minutes.',
      ].join('\n'),
    };
  },
};
