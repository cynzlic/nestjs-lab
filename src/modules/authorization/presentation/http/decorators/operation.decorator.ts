import { SetMetadata } from '@nestjs/common';
import { OPERATION_DECLARATION_METADATA } from '@/modules/authorization/application/services/operation-registry.service';
import type { OperationDeclaration } from '@/modules/authorization/domain/policies/operation-declaration.policy';

export function Operation(declaration: OperationDeclaration): MethodDecorator {
  return SetMetadata(OPERATION_DECLARATION_METADATA, declaration);
}

export function PublicOperation(name: string): MethodDecorator {
  return Operation({ name, public: true });
}
