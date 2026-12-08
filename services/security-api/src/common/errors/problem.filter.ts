import { ArgumentsHost, Catch, ExceptionFilter, HttpException, HttpStatus, Logger } from '@nestjs/common';
import { Request, Response } from 'express';

/**
 * RFC 7807 problem+json. One error shape across the whole API means the web
 * client has exactly one thing to render and one thing to test.
 */
@Catch()
export class ProblemFilter implements ExceptionFilter {
  private readonly logger = new Logger('http');

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<Request>();

    const status = exception instanceof HttpException
      ? exception.getStatus()
      : HttpStatus.INTERNAL_SERVER_ERROR;

    let body: Record<string, unknown>;
    if (exception instanceof HttpException) {
      const raw = exception.getResponse();
      body = typeof raw === 'string'
        ? { title: raw, status }
        : { status, ...(raw as object) };
    } else {
      // Never leak an internal stack trace to a caller. Log it, return a
      // correlation id, and let the operator join the two.
      this.logger.error(exception instanceof Error ? exception.stack : String(exception));
      body = { title: 'Internal server error', status };
    }

    response
      .status(status)
      .type('application/problem+json')
      .json({
        type: body.type ?? 'about:blank',
        ...body,
        instance: request.originalUrl,
        requestId: (request as any).id,
        timestamp: new Date().toISOString(),
      });
  }
}
