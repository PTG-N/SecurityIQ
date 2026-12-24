import 'reflect-metadata';
import { ValidationPipe, Logger } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import { DataSource } from 'typeorm';
import * as express from 'express';
import { AppModule } from './app.module';
import { installBodyLimits, largerLimitRoutes } from './body-limits';
import { ingestV1AgentReportEnabled } from './modules/ingest/ingest-flags';
import { ProblemFilter } from './common/errors/problem.filter';
import { TenancyInterceptor } from './common/tenancy/tenancy.interceptor';
import cookieParser from 'cookie-parser';

async function bootstrap() {
  const app = await NestFactory.create(AppModule, { bufferLogs: false, bodyParser: false });
  app.use(cookieParser());
  const logger = new Logger('bootstrap');

  // SR-15 (decision 12): a small default body limit, larger limits only on
  // the routes in body-limits.ts, and agent routes parsed only after
  // authentication (by AgentRequestGuard). Nest's own parser is off
  // (bodyParser: false above), so nothing else reads a body first.
  const bodyOpts = { v1AgentReportEnabled: ingestV1AgentReportEnabled() };
  installBodyLimits(app, { json: express.json, urlencoded: express.urlencoded }, bodyOpts);
  for (const r of largerLimitRoutes(bodyOpts)) logger.log(`body limit ${r.limitBytes} bytes: ${r.route}`);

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

  if ((process.env.AUTH_MODE ?? '').trim().toLowerCase() === 'dev') {
    logger.warn('AUTH_MODE=dev (pilot mode): development sign-in and tokens are accepted. Never use this in a shared environment.');
  }
}

bootstrap();
