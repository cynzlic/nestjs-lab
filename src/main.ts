import { NestFactory } from '@nestjs/core';
import {
  FastifyAdapter,
  NestFastifyApplication,
} from '@nestjs/platform-fastify';
import compression from '@fastify/compress';
import fastifyCookie from '@fastify/cookie';
import { Logger, ValidationPipe } from '@nestjs/common';
import {
  initializeTransactionalContext,
  StorageDriver,
} from 'typeorm-transactional';

import { AppModule } from './core/app/app.module';
import { ConfigService } from '@/core/config/config.service';
import { buildCorsOptions } from '@/core/http/cors.options';
import { createOpenApiDocument } from '@/core/openapi/openapi.document';
import { OpenApiDocumentStore } from '@/core/openapi/openapi-document.store';
import { FASTIFY_SERVER_OPTIONS } from '@/core/http/fastify.options';

async function bootstrap() {
  initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter(FASTIFY_SERVER_OPTIONS),
  );

  await app.register(compression);

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
    }),
  );

  const configService = app.get(ConfigService);

  app.enableCors(
    buildCorsOptions({
      trustedOrigins: configService.get('AUTH_TRUSTED_ORIGINS'),
    }),
  );

  await app.register(fastifyCookie, {
    secret: configService.get('COOKIE_SECRET'),
  });

  if (String(configService.get('OPENAPI_ENABLED')) === 'true') {
    app.get(OpenApiDocumentStore).publish(createOpenApiDocument(app));
  }

  const port = configService.get('PORT');

  await app.listen(port);
}

bootstrap().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'unknown error';
  new Logger('Bootstrap').error(`startup failed: ${message}`);
  process.exit(1);
});
