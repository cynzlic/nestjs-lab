import {
  confirmSchema,
  RegisterRequestBody,
  registerSchema,
  resendSchema,
} from './registration.schema';

describe('confirmSchema', () => {
  const attemptId = '550e8400-e29b-41d4-a716-446655440000';
  const token = 'A'.repeat(43);

  it.each([[{ attemptId, code: '123456' }], [{ token }]])(
    'accepts %j',
    (body) => {
      expect(confirmSchema.validate(body).error).toBeUndefined();
    },
  );

  it.each([
    [{}],
    [{ code: '123456' }],
    [{ attemptId, code: '12345' }],
    [{ attemptId, code: '123456', token }],
    [{ attemptId, token }],
    [{ token: 'short' }],
  ])('rejects %j', (body) => {
    expect(confirmSchema.validate(body).error).toBeDefined();
  });

  it('never echoes the submitted code or token in error messages', () => {
    const badCode = confirmSchema.validate({ attemptId, code: '12345' });
    const badToken = confirmSchema.validate({ token: 'leaked-token-value' });

    expect(badCode.error?.message).not.toContain('12345');
    expect(badToken.error?.message).not.toContain('leaked-token-value');
  });
});

describe('resendSchema', () => {
  it('normalizes the email the same way as registration', () => {
    const result = resendSchema.validate({ email: '  User+Tag@Example.com ' });

    expect(result.error).toBeUndefined();
    expect(result.value).toEqual({ email: 'user+tag@example.com' });
  });
});

describe('registerSchema', () => {
  it('never echoes a rejected password in error messages', () => {
    const password = 'nodigitsatall';

    const { error } = registerSchema.validate(
      { email: 'user@example.com', password },
      { abortEarly: false },
    );

    expect(error).toBeDefined();
    expect(error?.message).not.toContain(password);
  });

  const validPassword = 'Password1';

  describe('email validation and normalization', () => {
    it('trims outer whitespace and lowercases email', () => {
      const result = registerSchema.validate({
        email: '  User.Name@Example.COM  ',
        password: validPassword,
      });

      expect(result.error).toBeUndefined();
      expect(result.value).toEqual<RegisterRequestBody>({
        email: 'user.name@example.com',
        password: validPassword,
      });
    });

    it('preserves plus-addressed subtags as distinct emails', () => {
      const first = registerSchema.validate({
        email: 'user+tag1@example.com',
        password: validPassword,
      });
      const second = registerSchema.validate({
        email: 'user+tag2@example.com',
        password: validPassword,
      });

      expect(first.error).toBeUndefined();
      expect(second.error).toBeUndefined();
      expect((first.value as RegisterRequestBody).email).toBe(
        'user+tag1@example.com',
      );
      expect((second.value as RegisterRequestBody).email).toBe(
        'user+tag2@example.com',
      );
      expect((first.value as RegisterRequestBody).email).not.toBe(
        (second.value as RegisterRequestBody).email,
      );
    });

    it('accepts email at maximum length of 254 characters', () => {
      const localPart = 'a'.repeat(64);
      const label = 'b'.repeat(61);
      const email254 = `${localPart}@${label}.${label}.${'c'.repeat(61)}.com`;

      expect(email254).toHaveLength(254);

      const result = registerSchema.validate({
        email: email254,
        password: validPassword,
      });

      expect(result.error).toBeUndefined();
      expect((result.value as RegisterRequestBody).email).toBe(email254);
    });

    it('rejects email exceeding 254 characters', () => {
      const localPart = 'a'.repeat(64);
      const label = 'b'.repeat(61);
      const email255 = `${localPart}@${label}.${label}.${'c'.repeat(62)}.com`;

      expect(email255).toHaveLength(255);

      const result = registerSchema.validate({
        email: email255,
        password: validPassword,
      });

      expect(result.error).toBeDefined();
    });

    it('rejects a 320-character email (old RFC upper bound) because the cap is 254', () => {
      const email320 = `${'a'.repeat(308)}@example.com`;
      expect(email320).toHaveLength(320);

      const result = registerSchema.validate({
        email: email320,
        password: validPassword,
      });

      expect(result.error).toBeDefined();
    });

    it.each([
      '',
      '   ',
      'not-an-email',
      'user@',
      '@example.com',
      'user name@example.com',
    ])('rejects invalid email "%s"', (invalidEmail) => {
      const result = registerSchema.validate({
        email: invalidEmail,
        password: validPassword,
      });

      expect(result.error).toBeDefined();
    });
  });

  describe('password policy and edge cases', () => {
    it('accepts password of exact minimum length 8 with a letter and a digit', () => {
      const result = registerSchema.validate({
        email: 'user@example.com',
        password: 'Abcdef1g',
      });

      expect(result.error).toBeUndefined();
      expect((result.value as RegisterRequestBody).password).toBe('Abcdef1g');
    });

    it('rejects password shorter than 8 characters even with letter and digit', () => {
      const result = registerSchema.validate({
        email: 'user@example.com',
        password: 'Abcde1!',
      });

      expect(result.error).toBeDefined();
    });

    it('accepts password of exact maximum length 128 without truncating', () => {
      const pass128 = `A1${'x'.repeat(126)}`;
      expect(pass128).toHaveLength(128);

      const result = registerSchema.validate({
        email: 'user@example.com',
        password: pass128,
      });

      expect(result.error).toBeUndefined();
      expect((result.value as RegisterRequestBody).password).toBe(pass128);
    });

    it('rejects password longer than 128 characters instead of silently truncating', () => {
      const pass129 = `A1${'x'.repeat(127)}`;
      expect(pass129).toHaveLength(129);

      const result = registerSchema.validate({
        email: 'user@example.com',
        password: pass129,
      });

      expect(result.error).toBeDefined();
    });

    it('preserves leading and trailing spaces in password', () => {
      const passwordWithSpaces = '  Pass1word  ';

      const result = registerSchema.validate({
        email: 'user@example.com',
        password: passwordWithSpaces,
      });

      expect(result.error).toBeUndefined();
      expect((result.value as RegisterRequestBody).password).toBe(
        passwordWithSpaces,
      );
    });

    it('accepts non-Latin letters (such as Cyrillic) together with a digit', () => {
      const result = registerSchema.validate({
        email: 'user@example.com',
        password: 'Пароль123',
      });

      expect(result.error).toBeUndefined();
      expect((result.value as RegisterRequestBody).password).toBe('Пароль123');
    });

    it('rejects password without any letter (digits and symbols only)', () => {
      const result = registerSchema.validate({
        email: 'user@example.com',
        password: '12345678!@#',
      });

      expect(result.error).toBeDefined();
    });

    it('rejects password without any digit (letters and symbols only)', () => {
      const result = registerSchema.validate({
        email: 'user@example.com',
        password: 'Password!@#',
      });

      expect(result.error).toBeDefined();
    });

    it('rejects control characters such as null byte, newline, or tab', () => {
      for (const badPass of ['Pass1\x00word', 'Pass1\nword', 'Pass1\tword']) {
        const result = registerSchema.validate({
          email: 'user@example.com',
          password: badPass,
        });

        expect(result.error).toBeDefined();
      }
    });
  });
});
