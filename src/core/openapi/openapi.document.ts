import type { INestApplication } from '@nestjs/common';
import {
  DocumentBuilder,
  SwaggerModule,
  type OpenAPIObject,
} from '@nestjs/swagger';
import {
  ACCESS_COOKIE_SCHEME,
  AUTHORIZATION_EXTENSION,
  receiptSchemeName,
  type AuthorizationExtension,
} from '@/modules/authorization/presentation/http/decorators/operation-openapi';

export const OPENAPI_PATH = '/openapi.json';

export const AUTHORITATIVE_NOTE =
  'Security requirements and x-authorization extensions are generated from ' +
  'server-side operation metadata. The server metadata is authoritative: ' +
  'this document is informational and never grants or narrows access.';

type OperationObject = Record<string, unknown>;

function operationsOf(document: OpenAPIObject): OperationObject[] {
  return Object.values(document.paths).flatMap((item) =>
    Object.values(item as Record<string, unknown>).filter(
      (value): value is OperationObject =>
        typeof value === 'object' && value !== null,
    ),
  );
}

function registerReceiptSchemes(document: OpenAPIObject): void {
  document.components ??= {};
  document.components.securitySchemes ??= {};
  for (const operation of operationsOf(document)) {
    const extension = operation[AUTHORIZATION_EXTENSION] as
      | AuthorizationExtension
      | undefined;
    const header = extension?.receiptHeader;
    if (header === undefined) {
      continue;
    }
    document.components.securitySchemes[receiptSchemeName(header)] = {
      type: 'apiKey',
      in: 'header',
      name: header,
      description:
        'Single-use receipt; bypasses the session chain when present.',
    };
  }
}

export function createOpenApiDocument(app: INestApplication): OpenAPIObject {
  const config = new DocumentBuilder()
    .setTitle('nestjs-lab API')
    .setDescription(AUTHORITATIVE_NOTE)
    .addCookieAuth(
      ACCESS_COOKIE_SCHEME,
      {
        type: 'apiKey',
        in: 'cookie',
        name: ACCESS_COOKIE_SCHEME,
        description:
          'HttpOnly access cookie set by POST /auth/login; never sent as a header.',
      },
      ACCESS_COOKIE_SCHEME,
    )
    .build();
  const document = SwaggerModule.createDocument(app, config);
  registerReceiptSchemes(document);
  return document;
}
