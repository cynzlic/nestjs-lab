import { Inject, Injectable } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import {
  AUTHORIZATION_AUDIT_EVENTS,
  AUTHORIZATION_AUDIT_PORT,
  type AuthorizationAuditPort,
} from '@/modules/authorization/application/ports/authorization-audit.port';
import {
  RECEIPT_VERIFIERS,
  type ReceiptVerifierRegistry,
} from '@/modules/authorization/application/ports/receipt-verifier.port';
import {
  DECLARATION_DEFECTS,
  resolveDeclaration,
  type DeclarationDefect,
  type DeclarationResolution,
} from '@/modules/authorization/domain/policies/operation-declaration.policy';

export const OPERATION_DECLARATION_METADATA = 'authorization:operation';

type Target = object;

export interface RouteHandlerDescriptor {
  readonly handler: Target;
  readonly controller: Target;
  readonly route: string;
}

export interface RouteDefect {
  readonly route: string;
  readonly defect: DeclarationDefect;
}

@Injectable()
export class OperationRegistryService {
  private readonly resolutions = new WeakMap<Target, DeclarationResolution>();
  private readonly knownVerifiers: ReadonlySet<string>;
  private routeDefects: readonly RouteDefect[] = [];
  private scanned = false;

  constructor(
    private readonly reflector: Reflector,
    @Inject(RECEIPT_VERIFIERS)
    verifiers: ReceiptVerifierRegistry,
    @Inject(AUTHORIZATION_AUDIT_PORT)
    private readonly audit: AuthorizationAuditPort,
  ) {
    this.knownVerifiers = new Set(verifiers.keys());
  }

  registerRoutes(routes: readonly RouteHandlerDescriptor[]): void {
    const resolved = routes.map((route) => ({
      route,
      resolution: this.evaluate(route.handler, route.controller),
    }));
    const duplicates = this.duplicateNames(resolved.map((r) => r.resolution));

    const defects: RouteDefect[] = [];
    for (const { route, resolution } of resolved) {
      const final =
        resolution.ok && duplicates.has(resolution.operation.name)
          ? this.defective(DECLARATION_DEFECTS.DUPLICATE_NAME)
          : resolution;
      this.resolutions.set(route.handler, final);
      if (!final.ok) {
        defects.push({ route: route.route, defect: final.defect });
        this.audit.record(AUTHORIZATION_AUDIT_EVENTS.DECLARATION_DEFECT, {
          route: route.route,
          defect: final.defect,
        });
      }
    }
    this.routeDefects = defects;
    this.scanned = true;
  }

  resolve(handler: Target, controller: Target): DeclarationResolution {
    const cached = this.resolutions.get(handler);
    if (cached !== undefined) {
      return cached;
    }
    const resolution = this.evaluate(handler, controller);
    this.resolutions.set(handler, resolution);
    return resolution;
  }

  isReady(): boolean {
    return this.scanned && this.routeDefects.length === 0;
  }

  defects(): readonly RouteDefect[] {
    return this.routeDefects;
  }

  private evaluate(handler: Target, controller: Target): DeclarationResolution {
    if (this.read(controller) !== undefined) {
      return this.defective(DECLARATION_DEFECTS.CLASS_LEVEL);
    }
    return resolveDeclaration(this.read(handler), this.knownVerifiers);
  }

  private read(target: Target): unknown {
    return this.reflector.get<unknown>(
      OPERATION_DECLARATION_METADATA,
      target as () => void,
    );
  }

  private duplicateNames(
    resolutions: readonly DeclarationResolution[],
  ): ReadonlySet<string> {
    const seen = new Set<string>();
    const duplicates = new Set<string>();
    for (const resolution of resolutions) {
      if (!resolution.ok) {
        continue;
      }
      const { name } = resolution.operation;
      if (seen.has(name)) {
        duplicates.add(name);
      }
      seen.add(name);
    }
    return duplicates;
  }

  private defective(defect: DeclarationDefect): DeclarationResolution {
    return { ok: false, defect };
  }
}
