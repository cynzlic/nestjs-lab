import { Injectable, type NestMiddleware } from '@nestjs/common';
import type { IncomingMessage, ServerResponse } from 'http';
import { InvalidUserIdError } from '@/modules/users/domain/errors/users.errors';
import { isValidUserId } from '@/modules/users/domain/policies/user-id.policy';

const USER_ROUTE = /^\/users\/([^/]*)(?:\/photo)?\/?$/;

type MiddlewareRequest = IncomingMessage & { originalUrl?: string };

export function userIdSegmentOf(url: string): string | null {
  const path = url.split(/[?#]/, 1)[0];
  const match = USER_ROUTE.exec(path);
  return match === null ? null : match[1];
}

@Injectable()
export class UserIdFormatMiddleware implements NestMiddleware {
  use(
    request: MiddlewareRequest,
    response: ServerResponse,
    next: () => void,
  ): void {
    const segment = userIdSegmentOf(request.originalUrl ?? request.url ?? '');
    if (segment === null || isValidUserId(segment)) {
      next();
      return;
    }
    const error = new InvalidUserIdError();
    response.statusCode = error.status;
    response.setHeader('Content-Type', 'application/json; charset=utf-8');
    response.setHeader('Cache-Control', 'no-store');
    response.end(JSON.stringify({ code: error.code, message: error.message }));
  }
}
