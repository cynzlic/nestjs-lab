import { BadRequestException } from '@nestjs/common';
import Joi from 'joi';
import { JoiValidationPipe } from './joi-validation.pipe';

interface SampleBody {
  name: string;
  secret: string;
}

const sampleSchema = Joi.object<SampleBody>({
  name: Joi.string().trim().lowercase().required(),
  secret: Joi.string().min(8).required(),
});

describe('JoiValidationPipe', () => {
  const pipe = new JoiValidationPipe<SampleBody>(sampleSchema);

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
      name: '  Alice ',
      secret: '  secret42  ',
      role: 'admin',
    });

    expect(result).toEqual({ name: 'alice', secret: '  secret42  ' });
  });

  it('rejects invalid input with 400 and reports every failing field', () => {
    const error = captureError({ name: 42, secret: 'short' });

    expect(error).toBeInstanceOf(BadRequestException);
    expect(error.getStatus()).toBe(400);
    const body = error.getResponse() as {
      code: string;
      details: { field: string }[];
    };
    expect(body.code).toBe('VALIDATION_FAILED');
    expect(new Set(body.details.map((d) => d.field))).toEqual(
      new Set(['name', 'secret']),
    );
  });
});
