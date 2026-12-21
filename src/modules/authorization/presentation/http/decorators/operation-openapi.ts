import {
  ApiCookieAuth,
  ApiExtension,
  ApiForbiddenResponse,
  ApiSecurity,
  ApiServiceUnavailableResponse,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { SESSION_COOKIES } from '@auth/domain/policies/session.policy';
import type { OperationDeclaration } from '@/modules/authorization/domain/policies/operation-declaration.policy';

export const AUTHORIZATION_EXTENSION = 'x-authorization';
export const ACCESS_COOKIE_SCHEME = SESSION_COOKIES.ACCESS;
export const AUTHORITATIVE_SOURCE = 'server-metadata';

export function receiptSchemeName(header: string): string {
  return `receipt_${header.toLowerCase().replace(/-/g, '_')}`;
}

export interface AuthorizationExtension {
  readonly source: typeof AUTHORITATIVE_SOURCE;
  readonly operation: string;
  readonly public: boolean;
  readonly permission?: string;
  readonly receiptHeader?: string;
  readonly critical?: boolean;
}

export function describeDeclaration(
  declaration: OperationDeclaration,
): AuthorizationExtension {
  return {
    source: AUTHORITATIVE_SOURCE,
    operation: declaration.name,
    public: declaration.public === true,
    ...(declaration.permission === undefined
      ? {}
      : { permission: declaration.permission }),
    ...(declaration.receipt === undefined
      ? {}
      : { receiptHeader: declaration.receipt.header }),
    ...(declaration.critical === undefined
      ? {}
      : { critical: declaration.critical }),
  };
}

const ERROR_SCHEMA = {
  type: 'object',
  required: ['code', 'message'],
  properties: { code: { type: 'string' }, message: { type: 'string' } },
};

export function openApiAnnotationsFor(
  declaration: OperationDeclaration,
): MethodDecorator[] {
  const annotations: MethodDecorator[] = [
    ApiExtension(
      AUTHORIZATION_EXTENSION,
      describeDeclaration(declaration),
    ) as MethodDecorator,
  ];
  if (declaration.public === true) {
    return annotations;
  }
  if (declaration.receipt !== undefined) {
    annotations.push(
      ApiSecurity(receiptSchemeName(declaration.receipt.header)),
    );
  }
  if (declaration.permission !== undefined) {
    annotations.push(
      ApiCookieAuth(ACCESS_COOKIE_SCHEME),
      ApiUnauthorizedResponse({
        description: 'invalid_session',
        schema: ERROR_SCHEMA,
      }),
    );
  }
  annotations.push(
    ApiForbiddenResponse({
      description: 'permission_denied | ownership_denied | csrf_rejected',
      schema: ERROR_SCHEMA,
    }),
    ApiServiceUnavailableResponse({
      description: 'authorization_unavailable',
      schema: ERROR_SCHEMA,
    }),
  );
  return annotations;
}
