import { Injectable } from '@nestjs/common';
import type { OpenAPIObject } from '@nestjs/swagger';

@Injectable()
export class OpenApiDocumentStore {
  private document: OpenAPIObject | null = null;

  publish(document: OpenAPIObject): void {
    this.document = document;
  }

  current(): OpenAPIObject | null {
    return this.document;
  }
}
