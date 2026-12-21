import { SetMetadata, applyDecorators } from '@nestjs/common';
import { OPERATION_DECLARATION_METADATA } from '@/modules/authorization/application/services/operation-registry.service';
import type { OperationDeclaration } from '@/modules/authorization/domain/policies/operation-declaration.policy';
import { openApiAnnotationsFor } from './operation-openapi';

export function Operation(declaration: OperationDeclaration): MethodDecorator {
  return applyDecorators(
    SetMetadata(OPERATION_DECLARATION_METADATA, declaration),
    ...openApiAnnotationsFor(declaration),
  );
}

export function PublicOperation(name: string): MethodDecorator {
  return Operation({ name, public: true });
}
