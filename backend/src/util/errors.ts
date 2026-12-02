export class HttpError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = 'HttpError';
  }
}

export const badRequest = (code: string, message: string, details?: unknown): HttpError => new HttpError(400, code, message, details);
export const unauthorized = (message = 'Authentication required'): HttpError => new HttpError(401, 'unauthenticated', message);
export const forbidden = (message = 'You are not permitted to perform this action', code = 'forbidden'): HttpError => new HttpError(403, code, message);
export const notFound = (what = 'Resource'): HttpError => new HttpError(404, 'not_found', `${what} not found`);
export const conflict = (code: string, message: string, details?: unknown): HttpError => new HttpError(409, code, message, details);
