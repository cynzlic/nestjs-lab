import {
  Injectable,
  type OnApplicationBootstrap,
  RequestMethod,
} from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { DiscoveryService, MetadataScanner } from '@nestjs/core';
import {
  OperationRegistryService,
  type RouteHandlerDescriptor,
} from '@/modules/authorization/application/services/operation-registry.service';

function pathSegments(value: unknown): string {
  const first: unknown = Array.isArray(value) ? value[0] : value;
  return typeof first === 'string' ? first : '';
}

export function routeLabel(
  method: RequestMethod,
  controllerPath: unknown,
  handlerPath: unknown,
): string {
  const path = `/${pathSegments(controllerPath)}/${pathSegments(handlerPath)}`
    .replace(/\/+/g, '/')
    .replace(/(.)\/$/, '$1');
  return `${RequestMethod[method]} ${path}`;
}

@Injectable()
export class RouteDeclarationScanner implements OnApplicationBootstrap {
  constructor(
    private readonly discovery: DiscoveryService,
    private readonly scanner: MetadataScanner,
    private readonly registry: OperationRegistryService,
  ) {}

  onApplicationBootstrap(): void {
    this.registry.registerRoutes(this.collectRoutes());
  }

  private collectRoutes(): RouteHandlerDescriptor[] {
    const routes: RouteHandlerDescriptor[] = [];
    for (const wrapper of this.discovery.getControllers()) {
      const instance: unknown = wrapper.instance;
      const metatype = wrapper.metatype;
      if (!instance || !metatype) {
        continue;
      }
      const prototype = Object.getPrototypeOf(instance as object) as Record<
        string,
        unknown
      >;
      const controllerPath: unknown = Reflect.getMetadata(
        PATH_METADATA,
        metatype,
      );
      for (const name of this.scanner.getAllMethodNames(prototype)) {
        const handler = prototype[name];
        if (typeof handler !== 'function') {
          continue;
        }
        const method = Reflect.getMetadata(METHOD_METADATA, handler) as
          | RequestMethod
          | undefined;
        if (method === undefined) {
          continue;
        }
        routes.push({
          handler,
          controller: metatype,
          route: routeLabel(
            method,
            controllerPath,
            Reflect.getMetadata(PATH_METADATA, handler),
          ),
        });
      }
    }
    return routes;
  }
}
