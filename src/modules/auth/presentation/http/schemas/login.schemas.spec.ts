import {
  loginConfirmSchema,
  loginResendSchema,
  loginSchema,
  type LoginRequestBody,
} from './login.schema';

const ATTEMPT = '0b6f3c1e-2d4a-4f5b-8c7d-9e0f1a2b3c4d';
const SECRET = 'A'.repeat(21) + '_-' + 'b'.repeat(20);

function validLogin(body: object): LoginRequestBody {
  const result = loginSchema.validate(body);
  expect(result.error).toBeUndefined();
  return result.value as LoginRequestBody;
}

describe('loginSchema', () => {
  it('trims and lowercases the email', () => {
    const value = validLogin({ email: '  User@Example.COM ', password: 'x' });
    expect(value.email).toBe('user@example.com');
  });

  it('keeps +tag addresses distinct', () => {
    const value = validLogin({ email: 'User+Tag@example.com', password: 'x' });
    expect(value.email).toBe('user+tag@example.com');
  });

  it('preserves password whitespace exactly', () => {
    const password = '  pass with  spaces 1  ';
    expect(validLogin({ email: 'a@example.com', password }).password).toBe(
      password,
    );
  });

  it('rejects an overlong password instead of truncating', () => {
    const { error } = loginSchema.validate({
      email: 'a@example.com',
      password: 'a1'.repeat(65),
    });
    expect(error?.details[0].type).toBe('string.max');
  });

  it.each([
    [{ password: 'x' }],
    [{ email: 'not-an-email', password: 'x' }],
    [{ email: 'a@example.com' }],
    [{ email: 'a@example.com', password: '' }],
  ])('rejects malformed payload %p', (body) => {
    expect(loginSchema.validate(body).error).toBeDefined();
  });
});

describe('loginConfirmSchema', () => {
  it('accepts an OTP form', () => {
    expect(
      loginConfirmSchema.validate({ attemptId: ATTEMPT, code: '012345' }).error,
    ).toBeUndefined();
  });

  it('accepts a magic-link attemptId.secret token', () => {
    expect(
      loginConfirmSchema.validate({ token: `${ATTEMPT}.${SECRET}` }).error,
    ).toBeUndefined();
  });

  it.each([
    [{ attemptId: ATTEMPT, code: '12345' }],
    [{ attemptId: ATTEMPT, code: '1234567' }],
    [{ attemptId: ATTEMPT, code: '12345a' }],
    [{ code: '123456' }],
    [{ attemptId: 'nope', code: '123456' }],
    [{ token: `${ATTEMPT}.short` }],
    [{ token: SECRET }],
    [{ token: `${ATTEMPT}.${SECRET}`, attemptId: ATTEMPT }],
    [{ attemptId: ATTEMPT, code: '123456', token: `${ATTEMPT}.${SECRET}` }],
    [{}],
  ])('rejects malformed confirm payload %p', (body) => {
    expect(loginConfirmSchema.validate(body).error).toBeDefined();
  });

  it('never echoes a submitted code or token in error messages', () => {
    const badCode = loginConfirmSchema.validate({
      attemptId: ATTEMPT,
      code: '98765x',
    });
    const badToken = loginConfirmSchema.validate({
      token: `${ATTEMPT}.secret-value-here`,
    });
    expect(badCode.error?.message).not.toContain('98765x');
    expect(badToken.error?.message).not.toContain('secret-value-here');
  });
});

describe('loginResendSchema', () => {
  it('requires a UUID attemptId', () => {
    expect(
      loginResendSchema.validate({ attemptId: ATTEMPT }).error,
    ).toBeUndefined();
    expect(loginResendSchema.validate({}).error).toBeDefined();
    expect(loginResendSchema.validate({ attemptId: 'x' }).error).toBeDefined();
  });
});
