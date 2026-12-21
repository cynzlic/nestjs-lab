import { SetMetadata } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { DECLARATION_DEFECTS } from '@/modules/authorization/domain/policies/operation-declaration.policy';
import {
  OPERATION_DECLARATION_METADATA,
  OperationRegistryService,
} from './operation-registry.service';

const declare = (value: unknown) =>
  SetMetadata(OPERATION_DECLARATION_METADATA, value);

class Controller {
  @declare({ name: 'items.list', permission: 'items@read' })
  list(): void {}

  @declare({ name: 'items.open', public: true })
  open(): void {}

  @declare({ name: 'items.list', permission: 'items@write' })
  duplicate(): void {}

  @declare({ name: 'items.bad', public: true, permission: 'items@read' })
  conflicting(): void {}

  undeclared(): void {}
}

@declare({ name: 'class.level', public: true })
class ClassLevelController {
  @declare({ name: 'class.method', public: true })
  method(): void {}
}

const handlerOf = (target: object, name: string): object =>
  Reflect.get(target, name) as object;
const h = (name: keyof Controller) => handlerOf(Controller.prototype, name);

describe('OperationRegistryService', () => {
  const audit = { record: jest.fn() };
  let registry: OperationRegistryService;

  beforeEach(() => {
    audit.record.mockClear();
    registry = new OperationRegistryService(
      new Reflector(),
      new Map([['deletion', { verify: jest.fn() }]]),
      audit,
    );
  });

  it('is not ready before routes are scanned', () => {
    expect(registry.isReady()).toBe(false);
  });

  it('becomes ready when every route is validly declared', () => {
    registry.registerRoutes([
      { handler: h('open'), controller: Controller, route: 'GET /items/open' },
    ]);
    expect(registry.isReady()).toBe(true);
    expect(registry.resolve(h('open'), Controller)).toEqual({
      ok: true,
      operation: { kind: 'public', name: 'items.open' },
    });
  });

  it('blocks readiness and records defects for bad declarations', () => {
    registry.registerRoutes([
      { handler: h('list'), controller: Controller, route: 'GET /items' },
      {
        handler: h('duplicate'),
        controller: Controller,
        route: 'POST /items',
      },
      { handler: h('conflicting'), controller: Controller, route: 'GET /bad' },
      { handler: h('undeclared'), controller: Controller, route: 'GET /none' },
      { handler: h('open'), controller: Controller, route: 'GET /open' },
    ]);

    expect(registry.isReady()).toBe(false);
    expect(registry.defects()).toEqual([
      { route: 'GET /items', defect: DECLARATION_DEFECTS.DUPLICATE_NAME },
      { route: 'POST /items', defect: DECLARATION_DEFECTS.DUPLICATE_NAME },
      { route: 'GET /bad', defect: DECLARATION_DEFECTS.CONFLICTING },
      { route: 'GET /none', defect: DECLARATION_DEFECTS.MISSING },
    ]);
    expect(audit.record).toHaveBeenCalledWith('authz.declaration.defect', {
      route: 'GET /none',
      defect: 'missing',
    });
    expect(registry.resolve(h('list'), Controller)).toEqual({
      ok: false,
      defect: DECLARATION_DEFECTS.DUPLICATE_NAME,
    });
    expect(registry.resolve(h('open'), Controller).ok).toBe(true);
  });

  it('rejects class-level declarations', () => {
    expect(
      registry.resolve(
        handlerOf(ClassLevelController.prototype, 'method'),
        ClassLevelController,
      ),
    ).toEqual({ ok: false, defect: DECLARATION_DEFECTS.CLASS_LEVEL });
  });

  it('resolves and caches handlers that were not scanned', () => {
    const first = registry.resolve(h('undeclared'), Controller);
    expect(first).toEqual({ ok: false, defect: DECLARATION_DEFECTS.MISSING });
    expect(registry.resolve(h('undeclared'), Controller)).toBe(first);
  });
});
