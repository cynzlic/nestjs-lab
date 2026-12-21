import { NotFoundException } from '@nestjs/common';
import type { OpenAPIObject } from '@nestjs/swagger';
import { OpenApiDocumentStore } from './openapi-document.store';
import { OpenApiController } from './openapi.controller';

describe('OpenApiController', () => {
  it('returns 404 while no document is published', () => {
    const controller = new OpenApiController(new OpenApiDocumentStore());
    expect(() => controller.document()).toThrow(NotFoundException);
  });

  it('serves the published document', () => {
    const store = new OpenApiDocumentStore();
    const document = { openapi: '3.0.0' } as OpenAPIObject;
    store.publish(document);
    expect(new OpenApiController(store).document()).toBe(document);
  });
});
