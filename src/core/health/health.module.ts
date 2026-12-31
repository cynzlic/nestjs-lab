import {
  type DynamicModule,
  Module,
  type ModuleMetadata,
  type Type,
} from '@nestjs/common';
import { TerminusModule } from '@nestjs/terminus';

import { HealthController } from './health.controller';
import { HealthService } from './health.service';
import {
  READINESS_INDICATORS,
  type ReadinessIndicator,
} from './readiness-indicator';

export interface HealthModuleOptions {
  imports?: ModuleMetadata['imports'];
  indicators?: Type<ReadinessIndicator>[];
}

@Module({
  imports: [TerminusModule],
  controllers: [HealthController],
  providers: [HealthService],
})
export class HealthModule {
  static forRoot(options: HealthModuleOptions = {}): DynamicModule {
    const indicators = options.indicators ?? [];
    return {
      module: HealthModule,
      imports: options.imports ?? [],
      providers: [
        {
          provide: READINESS_INDICATORS,
          useFactory: (...resolved: ReadinessIndicator[]) => resolved,
          inject: indicators,
        },
      ],
    };
  }
}
