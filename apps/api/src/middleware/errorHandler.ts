/**
 * @fileoverview SECUREGUARD Centralized Error Handling Middleware
 * Intercepts unhandled errors, Zod validation errors, and formats standard API error responses.
 */

import { Request, Response, NextFunction } from 'express';
import { ZodError } from 'zod';
import { createLogger } from '@secureguard/logger';

const logger = createLogger('ErrorHandler');

export function errorHandler(
  err: any,
  req: Request,
  res: Response,
  next: NextFunction
): void {
  // 1. Handle Zod Validation Errors
  if (err instanceof ZodError) {
    const formattedErrors: Record<string, string[]> = {};
    err.errors.forEach(e => {
      const field = e.path.join('.') || 'body';
      if (!formattedErrors[field]) formattedErrors[field] = [];
      formattedErrors[field].push(e.message);
    });

    res.status(400).json({
      success: false,
      error: 'Validation failed: Please inspect input errors',
      errors: formattedErrors,
      timestamp: new Date().toISOString()
    });
    return;
  }

  // 2. Handle malformed JSON body parse errors
  if (err instanceof SyntaxError && (err as any).status === 400 && 'body' in err) {
    res.status(400).json({
      success: false,
      error: 'Invalid JSON payload in request body',
      timestamp: new Date().toISOString()
    });
    return;
  }

  // 3. Handle standard HTTP Errors and mask 500s in production
  const safeErr = err && typeof err === 'object' ? err : { message: String(err || 'Internal Server Error') };
  const rawCode = Number(safeErr.statusCode ?? safeErr.status);
  const statusCode = Number.isInteger(rawCode) && rawCode >= 400 && rawCode <= 599 ? rawCode : 500;
  const message = statusCode >= 500 && process.env.NODE_ENV === 'production'
    ? 'Internal Server Error'
    : (safeErr.message || 'Internal Server Error');

  logger.error(`Unhandled Exception on [${req.method} ${req.url}]: ${message}`, safeErr, {
    ip: req.ip,
    userAgent: req.headers ? req.headers['user-agent'] : undefined
  });

  res.status(statusCode).json({
    success: false,
    error: message,
    timestamp: new Date().toISOString()
  });
}

export function notFoundHandler(req: Request, res: Response): void {
  res.status(404).json({
    success: false,
    error: `Endpoint not found: [${req.method}] ${req.originalUrl}`,
    timestamp: new Date().toISOString()
  });
}
