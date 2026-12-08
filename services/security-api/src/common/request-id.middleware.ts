import { Injectable, NestMiddleware } from '@nestjs/common';
import { NextFunction, Request, Response } from 'express';
import { v4 as uuid } from 'uuid';

/** Correlation id on every request, echoed to the client and stamped into logs. */
@Injectable()
export class RequestIdMiddleware implements NestMiddleware {
  use(req: Request & { id?: string }, res: Response, next: NextFunction) {
    req.id = (req.headers['x-request-id'] as string) || uuid();
    res.setHeader('x-request-id', req.id);
    next();
  }
}
