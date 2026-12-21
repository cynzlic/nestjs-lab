import { Controller, Get, Post, RequestMethod } from '@nestjs/common';
import { MetadataScanner, type DiscoveryService } from '@nestjs/core';
import type { OperationRegistryService } from '@/modules/authorization/application/services/operation-registry.service';
import {
  RouteDeclarationScanner,
  routeLabel,
} from './route-declaration.scanner';

@Controller('items')
class ItemsController {
  @Get()
  list(): void {}

  @Post(':id/archive')
  archive(): void {}

  helper(): void {}
}

describe('RouteDeclarationScanner', () => {
  it('registers every routed handler with a readable label', () => {
    const registerRoutes = jest.fn();
    const discovery = {
      getControllers: () => [
        { instance: new ItemsController(), metatype: ItemsController },
        { instance: undefined, metatype: ItemsController },
      ],
    } as unknown as DiscoveryService;
    const scanner = new RouteDeclarationScanner(
      discovery,
      new MetadataScanner(),
      {
        registerRoutes,
      } as unknown as OperationRegistryService,
    );

    scanner.onApplicationBootstrap();

    const handler = (name: string): unknown =>
      Reflect.get(ItemsController.prototype, name);
    expect(registerRoutes).toHaveBeenCalledWith([
      {
        handler: handler('list'),
        controller: ItemsController,
        route: 'GET /items',
      },
      {
        handler: handler('archive'),
        controller: ItemsController,
        route: 'POST /items/:id/archive',
      },
    ]);
  });

  it('normalizes slashes and array paths', () => {
    expect(routeLabel(RequestMethod.DELETE, ['/a/', 'b'], '/c/')).toBe(
      'DELETE /a/c',
    );
    expect(routeLabel(RequestMethod.GET, undefined, '/')).toBe('GET /');
  });
});
