import 'reflect-metadata';
import { ValidationPipe, Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { DataSource } from 'typeorm';
import * as express from 'express';
import { AppModule } from './app.module';
import { ProblemFilter } from './common/errors/problem.filter';
import { TenancyInterceptor } from './common/tenancy/tenancy.interceptor';
import cookieParser from 'cookie-parser';

async function bootstrap() {
  const app = await NestFactory.create(AppModule, { bufferLogs: false });
  app.use(cookieParser());
  const logger = new Logger('bootstrap');

  // Agent sweeps carry the full process table: ~650 KB raw, ~55 KB gzipped.
  // Express defaults to 100 KB, which silently rejects every real endpoint.
  // The cap is generous but finite — an unbounded body limit on an
  // unauthenticated ingest endpoint is a denial-of-service primitive.
  app.use(express.json({
    limit: '16mb',
    // Agent request signatures cover the exact bytes sent (docs/agent/WIRE.md),
    // so keep them for the agent-control routes only.
    verify: (req: any, _res: unknown, buf: Buffer) => {
      if (req.originalUrl?.startsWith('/api/v1/agent-control/')) req.rawBody = Buffer.from(buf);
    },
  }));
  app.use(express.urlencoded({ limit: '16mb', extended: true }));

  app.enableCors({
    origin: process.env.WEB_ORIGIN?.split(',') ?? ['http://localhost:3100'],
    credentials: true,
  });

  app.useGlobalPipes(
    new ValidationPipe({ whitelist: true, transform: true, forbidNonWhitelisted: false }),
  );
  app.useGlobalFilters(new ProblemFilter());
  app.useGlobalInterceptors(new TenancyInterceptor(app.get(DataSource)));

  const config = new DocumentBuilder()
    .setTitle('SecurityIQ API')
    .setDescription('Endpoint + AI Agent Security Intelligence')
    .setVersion('0.1.0')
    .addBearerAuth()
    .build();
  const document = SwaggerModule.createDocument(app, config);
  SwaggerModule.setup('docs', app, document, { jsonDocumentUrl: 'openapi.json' });

  const port = parseInt(process.env.PORT ?? '8000', 10);
  await app.listen(port);
  logger.log(`SecurityIQ API listening on http://localhost:${port}`);
  logger.log(`OpenAPI docs at http://localhost:${port}/docs`);

  if ((process.env.AUTH_MODE ?? 'dev') === 'dev') {
    logger.warn('AUTH_MODE=dev — development tokens are accepted. Never use this in a shared environment.');
  }
}

bootstrap();
