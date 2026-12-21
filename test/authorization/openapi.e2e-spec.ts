import { createOpenApiDocument } from '@/core/openapi/openapi.document';
import {
  OPERATION_DECLARATION_METADATA,
  OperationRegistryService,
} from '@/modules/authorization/application/services/operation-registry.service';
import { LoginController } from '@auth/presentation/http/login.controller';
import { RegistrationController } from '@auth/presentation/http/registration.controller';
import { SessionController } from '@auth/presentation/http/session.controller';
import {
  type AuthHttpHarness,
  createAuthHttpHarness,
} from '../auth/auth-http.harness';

type OperationObject = Record<string, unknown> & {
  security?: unknown;
  'x-authorization'?: { operation: string; permission?: string };
};

const CONTROLLERS = [
  LoginController,
  RegistrationController,
  SessionController,
];

describe('OpenAPI annotations mirror server metadata (integration)', () => {
  let h: AuthHttpHarness;

  beforeAll(async () => {
    h = await createAuthHttpHarness();
  });

  afterAll(() => h.close());

  it('documents every declared auth route exactly as the registry resolves it', () => {
    const document = createOpenApiDocument(h.app);
    const registry = h.app.get(OperationRegistryService);

    const documented = new Map<string, OperationObject>();
    for (const item of Object.values(document.paths)) {
      for (const operation of Object.values(item as object)) {
        const op = operation as OperationObject;
        if (op['x-authorization']) {
          documented.set(op['x-authorization'].operation, op);
        }
      }
    }

    let checked = 0;
    for (const controller of CONTROLLERS) {
      for (const name of Object.getOwnPropertyNames(controller.prototype)) {
        const handler = Reflect.get(controller.prototype, name) as object;
        if (
          Reflect.getMetadata(OPERATION_DECLARATION_METADATA, handler) ===
          undefined
        ) {
          continue;
        }
        const resolution = registry.resolve(handler, controller);
        if (!resolution.ok) {
          throw new Error(`defective declaration on ${name}`);
        }
        const { operation } = resolution;
        const doc = documented.get(operation.name);
        expect(doc).toBeDefined();
        if (operation.kind === 'public') {
          expect(doc?.security).toBeUndefined();
        } else {
          expect(doc?.security).toContainEqual({ access_token: [] });
          expect(doc?.['x-authorization']?.permission).toBe(
            operation.kind === 'protected'
              ? `${operation.required.permission}@${operation.required.action}`
              : undefined,
          );
        }
        checked += 1;
      }
    }
    expect(checked).toBe(9);
    expect(documented.get('auth.me')?.security).toEqual([{ access_token: [] }]);
  });
});
