import { PipeTransform, BadRequestException } from '@nestjs/common';
import type { ObjectSchema, ValidationResult } from 'joi';

export class JoiValidationPipe<
  T = Record<string, unknown>,
> implements PipeTransform<unknown, T> {
  constructor(private readonly schema: ObjectSchema<T>) {}

  transform(value: unknown): T {
    const result: ValidationResult<T> = this.schema.validate(value, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (result.error) {
      throw new BadRequestException({
        code: 'VALIDATION_FAILED',
        message: 'Fields validation failed',
        details: result.error.details.map((d) => ({
          field: d.path.join('.'),
          issue: d.message,
        })),
      });
    }

    return result.value;
  }
}
