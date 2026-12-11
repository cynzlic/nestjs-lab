import { BadRequestException } from '@nestjs/common';
import {
  registerSchema,
  type RegisterRequestBody,
} from '../schemas/registration.schema';
import { JoiValidationPipe } from './joi-validation.pipe';

describe('JoiValidationPipe', () => {
  const pipe = new JoiValidationPipe<RegisterRequestBody>(registerSchema);

  function captureError(value: unknown): BadRequestException {
    try {
      pipe.transform(value);
    } catch (error) {
      return error as BadRequestException;
    }
    throw new Error('expected the pipe to throw');
  }

  it('returns the validated, normalized value and strips unknown fields', () => {
    const result = pipe.transform({
      email: '  User@Example.com ',
      password: '  Pass1word  ',
      role: 'admin',
    });

    expect(result).toEqual({
      email: 'user@example.com',
      password: '  Pass1word  ',
    });
  });

  it('rejects invalid input with 400 and reports every failing field', () => {
    const error = captureError({ email: 'not-an-email', password: 'short' });

    expect(error).toBeInstanceOf(BadRequestException);
    expect(error.getStatus()).toBe(400);
    const body = error.getResponse() as {
      code: string;
      details: { field: string }[];
    };
    expect(body.code).toBe('VALIDATION_FAILED');
    // abortEarly is off, so one field may report several broken rules.
    expect(new Set(body.details.map((d) => d.field))).toEqual(
      new Set(['email', 'password']),
    );
  });

  it('never echoes the submitted password in the error body', () => {
    const password = 'nodigitsatall';

    const error = captureError({ email: 'user@example.com', password });

    expect(JSON.stringify(error.getResponse())).not.toContain(password);
  });
});
