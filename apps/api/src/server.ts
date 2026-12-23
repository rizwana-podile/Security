/**
 * @fileoverview SECUREGUARD Enterprise API & WebSocket Server
 * Main application entry point initializing database, express middlewares,
 * security protections, WebSocket telemetry stream, and REST routes.
 */

import http from 'http';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import { SYSTEM_CONFIG } from '@secureguard/config';
import { initDatabase } from '@secureguard/database';
import { createLogger } from '@secureguard/logger';
import { apiRouter } from './routes';
import { errorHandler, notFoundHandler } from './middleware/errorHandler';
import { socketServer } from './sockets';

const logger = createLogger('Server');

async function bootstrap() {
  const app = express();
  const server = http.createServer(app);

  // 1. Security & Hardening Middlewares
  app.use(helmet({
    contentSecurityPolicy: false // Allows client dashboard asset embedding
  }));
  app.use((_req, res, next) => {
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use(cors({
    origin: SYSTEM_CONFIG.CORS_ORIGINS,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With']
  }));

  app.use(express.json({ limit: '1mb' }));
  app.use(express.urlencoded({ extended: true, limit: '1mb' }));

  // 2. Global Rate Limiter
  const limiter = rateLimit({
    windowMs: SYSTEM_CONFIG.SECURITY.RATE_LIMIT_WINDOW_MS,
    max: SYSTEM_CONFIG.SECURITY.RATE_LIMIT_MAX_REQUESTS,
    standardHeaders: true,
    legacyHeaders: false,
    message: {
      success: false,
      error: 'Too many requests from this IP. Please try again after 15 minutes.'
    }
  });
  app.use(limiter);

  // 3. Request Logging
  app.use((req, res, next) => {
    const start = Date.now();
    res.on('finish', () => {
      const duration = Date.now() - start;
      if (req.url !== '/api/health') {
        logger.debug(`${req.method} ${req.originalUrl} [${res.statusCode}] - ${duration}ms`);
      }
    });
    next();
  });

  // 4. Mount REST API Routes
  app.use(SYSTEM_CONFIG.API_PREFIX, apiRouter);

  // 5. 404 & Centralized Error Handlers
  app.use(notFoundHandler);
  app.use(errorHandler);

  // 6. Initialize Database
  const dbStatus = await initDatabase();
  logger.info(`Database running in [${dbStatus.mode.toUpperCase()}] mode`);

  // 7. Initialize Real-Time WebSocket Server
  socketServer.initialize(server, SYSTEM_CONFIG.WS_PATH);

  // 8. Start HTTP Server
  const PORT = SYSTEM_CONFIG.API_PORT;
  server.listen(PORT, () => {
    logger.info(`========================================================`);
    logger.info(`  SECUREGUARD Enterprise Platform v${SYSTEM_CONFIG.APP_VERSION}`);
    logger.info(`  REST API listening on:   http://localhost:${PORT}${SYSTEM_CONFIG.API_PREFIX}`);
    logger.info(`  WebSocket listening on:  ws://localhost:${PORT}${SYSTEM_CONFIG.WS_PATH}`);
    logger.info(`  Health Check endpoint:   http://localhost:${PORT}${SYSTEM_CONFIG.API_PREFIX}/health`);
    logger.info(`========================================================`);
  });

  const shutdown = (signal: string) => {
    logger.info(`${signal} received. Closing SECUREGUARD HTTP server gracefully...`);
    server.close(() => {
      logger.info('HTTP server closed.');
      process.exit(0);
    });
  };

  process.once('SIGINT', () => shutdown('SIGINT'));
  process.once('SIGTERM', () => shutdown('SIGTERM'));

  return { app, server };
}

// Start server if executed directly
if (require.main === module) {
  bootstrap().catch(err => {
    logger.error('Fatal startup error:', err);
    process.exit(1);
  });
}

export { bootstrap };
