import { Controller, Get, NotFoundException } from '@nestjs/common';
import { ApiExcludeEndpoint, type OpenAPIObject } from '@nestjs/swagger';
import { PublicOperation } from '@/modules/authorization/presentation/http/decorators/operation.decorator';
import { OpenApiDocumentStore } from './openapi-document.store';

@Controller()
export class OpenApiController {
  constructor(private readonly store: OpenApiDocumentStore) {}

  @Get('openapi.json')
  @ApiExcludeEndpoint()
  @PublicOperation('openapi.document')
  document(): OpenAPIObject {
    const document = this.store.current();
    if (document === null) {
      throw new NotFoundException();
    }
    return document;
  }
}
