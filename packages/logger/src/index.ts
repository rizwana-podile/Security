/**
 * @fileoverview SECUREGUARD Enterprise Structured Logging System
 * High-performance JSON logger with correlation tracking, audit hooks,
 * and live SOC log event streaming capabilities.
 */

export type LogLevel = 'debug' | 'info' | 'warn' | 'error' | 'audit';

export interface LogEntry {
  timestamp: string;
  level: LogLevel;
  module: string;
  message: string;
  correlationId?: string;
  userId?: string;
  ipAddress?: string;
  metadata?: Record<string, any>;
  error?: {
    message: string;
    stack?: string;
    code?: string;
  };
}

export type LogListener = (entry: LogEntry) => void;

const SENSITIVE_KEY_PATTERN = /^(password|passwordhash|token|accesstoken|refreshtoken|secret|twofactorsecret|authorization|apikey)$/i;

export function resolveLogLevel(rawLevel?: string): LogLevel {
  const normalized = (rawLevel || '').trim().toLowerCase();
  if (normalized === 'debug' || normalized === 'info' || normalized === 'warn' || normalized === 'error' || normalized === 'audit') {
    return normalized;
  }
  return 'info';
}

export function redactMetadata(value: any, seen = new WeakSet<object>()): any {
  if (value === null || value === undefined || typeof value !== 'object') {
    return value;
  }
  if (seen.has(value)) return '[Circular]';
  seen.add(value);

  if (Array.isArray(value)) {
    return value.map(item => redactMetadata(item, seen));
  }

  const output: Record<string, any> = {};
  for (const [key, val] of Object.entries(value)) {
    if (SENSITIVE_KEY_PATTERN.test(key)) {
      output[key] = '[REDACTED]';
    } else {
      output[key] = redactMetadata(val, seen);
    }
  }
  return output;
}

export class LoggerService {
  private listeners: Set<LogListener> = new Set();
  private recentLogs: LogEntry[] = [];
  private maxRecentLogs = 2000;
  private currentLogLevel: LogLevel;

  constructor(initialLevel?: string) {
    const env = typeof globalThis !== 'undefined' && 'process' in globalThis
      ? (globalThis as any).process?.env ?? {}
      : {};
    this.currentLogLevel = resolveLogLevel(initialLevel ?? env.LOG_LEVEL);
  }

  private levelWeights: Record<LogLevel, number> = {
    debug: 10,
    info: 20,
    audit: 25,
    warn: 30,
    error: 40
  };

  public subscribe(listener: LogListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  public getRecentLogs(limit: number = 100): LogEntry[] {
    if (!Number.isFinite(limit) || limit <= 0) return [];
    const safeLimit = Math.floor(limit);
    return this.recentLogs.slice(-Math.min(safeLimit, this.recentLogs.length));
  }

  private shouldLog(level: LogLevel): boolean {
    return this.levelWeights[level] >= this.levelWeights[this.currentLogLevel];
  }

  private emit(entry: LogEntry): void {
    if (!this.shouldLog(entry.level)) return;

    const safeEntry: LogEntry = entry.metadata
      ? { ...entry, metadata: redactMetadata(entry.metadata) }
      : entry;

    this.recentLogs.push(safeEntry);
    if (this.recentLogs.length > this.maxRecentLogs) {
      this.recentLogs.shift();
    }

    // Broadcast to live listeners (e.g. WebSocket SOC stream)
    this.listeners.forEach(fn => {
      try {
        fn(safeEntry);
      } catch (err) {
        console.error('Failed to notify log listener:', err);
      }
    });

    // Console output with appropriate color/formatting
    const prefix = `[${safeEntry.timestamp}] [${safeEntry.level.toUpperCase()}] [${safeEntry.module}]`;
    if (safeEntry.level === 'error') {
      console.error(prefix, safeEntry.message, safeEntry.error || safeEntry.metadata || '');
    } else if (safeEntry.level === 'warn') {
      console.warn(prefix, safeEntry.message, safeEntry.metadata || '');
    } else if (safeEntry.level === 'audit') {
      console.log(`\x1b[36m${prefix}\x1b[0m`, safeEntry.message, safeEntry.metadata || '');
    } else {
      console.log(prefix, safeEntry.message, safeEntry.metadata || '');
    }
  }

  public createChild(module: string, defaultCorrelationId?: string) {
    return {
      debug: (message: string, metadata?: Record<string, any>) => {
        this.emit({
          timestamp: new Date().toISOString(),
          level: 'debug',
          module,
          message,
          correlationId: defaultCorrelationId,
          metadata
        });
      },
      info: (message: string, metadata?: Record<string, any>) => {
        this.emit({
          timestamp: new Date().toISOString(),
          level: 'info',
          module,
          message,
          correlationId: defaultCorrelationId,
          metadata
        });
      },
      warn: (message: string, metadata?: Record<string, any>) => {
        this.emit({
          timestamp: new Date().toISOString(),
          level: 'warn',
          module,
          message,
          correlationId: defaultCorrelationId,
          metadata
        });
      },
      error: (message: string, error?: any, metadata?: Record<string, any>) => {
        this.emit({
          timestamp: new Date().toISOString(),
          level: 'error',
          module,
          message,
          correlationId: defaultCorrelationId,
          metadata,
          error: error instanceof Error ? {
            message: error.message,
            stack: error.stack,
            code: (error as any).code
          } : error ? { message: String(error) } : undefined
        });
      },
      audit: (message: string, userId?: string, ipAddress?: string, metadata?: Record<string, any>) => {
        this.emit({
          timestamp: new Date().toISOString(),
          level: 'audit',
          module,
          message,
          userId,
          ipAddress,
          correlationId: defaultCorrelationId,
          metadata
        });
      }
    };
  }
}

export const logger = new LoggerService();
export const createLogger = (module: string, correlationId?: string) => logger.createChild(module, correlationId);
export default logger;
