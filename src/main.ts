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
import {
  OPENAPI_PATH,
  createOpenApiDocument,
} from '@/core/openapi/openapi.document';

async function bootstrap() {
  initializeTransactionalContext({ storageDriver: StorageDriver.AUTO });

  const app = await NestFactory.create<NestFastifyApplication>(
    AppModule,
    new FastifyAdapter(),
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
    const document = createOpenApiDocument(app);
    app
      .getHttpAdapter()
      .getInstance()
      .get(OPENAPI_PATH, (_request, reply) => reply.send(document));
  }

  const port = configService.get('PORT');

  await app.listen(port);
}

bootstrap().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : 'unknown error';
  new Logger('Bootstrap').error(`startup failed: ${message}`);
  process.exit(1);
});
