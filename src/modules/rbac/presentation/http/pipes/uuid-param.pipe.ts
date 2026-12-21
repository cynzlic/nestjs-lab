import {
  BadRequestException,
  Injectable,
  type PipeTransform,
} from '@nestjs/common';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

@Injectable()
export class UuidParamPipe implements PipeTransform<unknown, string> {
  constructor(private readonly field: string) {}

  transform(value: unknown): string {
    if (typeof value !== 'string' || !UUID.test(value)) {
      throw new BadRequestException({
        code: 'VALIDATION_FAILED',
        message: 'Fields validation failed',
        details: [{ field: this.field, issue: 'must be a valid UUID' }],
      });
    }
    return value.toLowerCase();
  }
}
