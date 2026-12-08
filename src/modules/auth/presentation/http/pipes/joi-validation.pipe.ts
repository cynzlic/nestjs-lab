import {
  BadRequestException,
  Injectable,
  type PipeTransform,
} from '@nestjs/common';
import type { ObjectSchema } from 'joi';

export interface JoiValidationErrorDetail {
  field: string;
  issue: string;
}

@Injectable()
export class JoiValidationPipe<T> implements PipeTransform<unknown, T> {
  constructor(private readonly schema: ObjectSchema) {}

  transform(value: unknown): T {
    const result = this.schema.validate(value, {
      abortEarly: false,
      stripUnknown: true,
    });

    if (result.error) {
      const details: JoiValidationErrorDetail[] = result.error.details.map(
        (detail) => ({
          field: detail.path.join('.'),
          issue: detail.message,
        }),
      );

      throw new BadRequestException({
        code: 'VALIDATION_FAILED',
        message: 'Fields validation failed',
        details,
      });
    }

    return result.value as T;
  }
}
