/**
 * @fileoverview SECUREGUARD Audit Trail Controller
 * Read-only inspection of immutable security audit logs with deep filtering.
 */

import { Response } from 'express';
import { queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { AuthenticatedRequest } from '../middleware/auth';

export class AuditController {
  public static async getLogs(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    const result = AuditService.getLogs(params);
    res.status(200).json({ success: true, data: result, timestamp: new Date().toISOString() });
  }

  public static async getLogById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const id = String(req.params.id || '').trim();
    if (!id || id.length > 128) {
      res.status(400).json({ success: false, error: 'Invalid audit record identifier' });
      return;
    }
    const log = AuditService.getLogById(id);
    if (!log) {
      res.status(404).json({ success: false, error: 'Audit record not found' });
      return;
    }
    res.status(200).json({ success: true, data: log, timestamp: new Date().toISOString() });
  }
}
