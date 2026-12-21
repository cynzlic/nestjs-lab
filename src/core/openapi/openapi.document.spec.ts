import { Controller, Get, Post } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  FastifyAdapter,
  type NestFastifyApplication,
} from '@nestjs/platform-fastify';
import type { OpenAPIObject } from '@nestjs/swagger';
import {
  Operation,
  PublicOperation,
} from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import { AUTHORITATIVE_NOTE, createOpenApiDocument } from './openapi.document';

@Controller('things')
class ThingsController {
  @Get('open')
  @PublicOperation('things.open')
  open(): void {}

  @Get()
  @Operation({ name: 'things.list', permission: 'things@read' })
  list(): void {}

  @Post('erase')
  @Operation({
    name: 'things.erase',
    permission: 'things@delete',
    receipt: { header: 'Deletion-Receipt', verifier: 'deletion' },
    critical: true,
  })
  erase(): void {}
}

describe('createOpenApiDocument', () => {
  let app: NestFastifyApplication;
  let document: OpenAPIObject;

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      controllers: [ThingsController],
    }).compile();
    app = moduleRef.createNestApplication<NestFastifyApplication>(
      new FastifyAdapter(),
    );
    await app.init();
    document = createOpenApiDocument(app);
  });

  afterAll(() => app.close());

  const op = (path: string, method: 'get' | 'post') =>
    document.paths[path][method] as unknown as Record<string, unknown>;

  it('states that server metadata is authoritative', () => {
    expect(document.info.description).toBe(AUTHORITATIVE_NOTE);
  });

  it('declares the HttpOnly access cookie scheme', () => {
    expect(document.components?.securitySchemes?.access_token).toMatchObject({
      type: 'apiKey',
      in: 'cookie',
      name: 'access_token',
    });
  });

  it('leaves public operations without security requirements', () => {
    const open = op('/things/open', 'get');
    expect(open.security).toBeUndefined();
    expect(open['x-authorization']).toEqual({
      source: 'server-metadata',
      operation: 'things.open',
      public: true,
    });
  });

  it('marks protected operations with the cookie scheme and error contracts', () => {
    const list = op('/things', 'get');
    expect(list.security).toEqual([{ access_token: [] }]);
    expect(Object.keys(list.responses as object)).toEqual(
      expect.arrayContaining(['401', '403', '503']),
    );
    expect(list['x-authorization']).toEqual({
      source: 'server-metadata',
      operation: 'things.list',
      public: false,
      permission: 'things@read',
    });
  });

  it('offers receipt or cookie as alternatives and registers the receipt scheme', () => {
    const erase = op('/things/erase', 'post');
    expect(erase.security).toEqual(
      expect.arrayContaining([
        { receipt_deletion_receipt: [] },
        { access_token: [] },
      ]),
    );
    expect(
      document.components?.securitySchemes?.receipt_deletion_receipt,
    ).toMatchObject({ type: 'apiKey', in: 'header', name: 'Deletion-Receipt' });
  });

  it('never documents the Authorization header as a credential', () => {
    expect(JSON.stringify(document)).not.toMatch(/bearer/i);
  });
});
