import { type DynamicModule, Module } from '@nestjs/common';
import { ConfigModule as NestConfigModule } from '@nestjs/config';

import type { ConfigExtension } from './config.extension';
import { ConfigService } from './config.service';
import { createConfigValidator } from './config.validation';

export interface ConfigModuleOptions {
  extensions?: readonly ConfigExtension[];
}

@Module({
  providers: [ConfigService],
  exports: [ConfigService],
})
export class ConfigModule {
  static forRoot(options: ConfigModuleOptions = {}): DynamicModule {
    return {
      module: ConfigModule,
      global: true,
      imports: [
        NestConfigModule.forRoot({
          isGlobal: true,
          validate: createConfigValidator(options.extensions),
        }),
      ],
    };
  }
}
