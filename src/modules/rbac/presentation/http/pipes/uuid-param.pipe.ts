import {
  BadRequestException,
  Injectable,
  type PipeTransform,
} from '@nestjs/common';
import { isRbacId } from '@/modules/rbac/domain/policies/rbac-naming.policy';

@Injectable()
export class UuidParamPipe implements PipeTransform<unknown, string> {
  constructor(private readonly field: string) {}

  transform(value: unknown): string {
    if (!isRbacId(value)) {
      throw new BadRequestException({
        code: 'VALIDATION_FAILED',
        message: 'Fields validation failed',
        details: [{ field: this.field, issue: 'must be a valid UUID' }],
      });
    }
    return value.toLowerCase();
  }
}
