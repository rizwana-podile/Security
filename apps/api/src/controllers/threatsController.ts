/**
 * @fileoverview SECUREGUARD Threats Controller
 * Full CRUD, MITRE ATT&CK correlation, scoring, and mitigation lifecycle.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createThreatSchema, updateThreatSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IThreat, ThreatStatus } from '@secureguard/types';
import { generateThreatCode, generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class ThreatsController {
  public static async getThreats(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.threats.all();

    const { type, severity, status } = req.query;
    if (type && type !== 'ALL') items = items.filter(t => t.type === type);
    if (severity && severity !== 'ALL') items = items.filter(t => t.severity === severity);
    if (status && status !== 'ALL') items = items.filter(t => t.status === status);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(t =>
        t.threatCode.toLowerCase().includes(q) ||
        t.name.toLowerCase().includes(q) ||
        t.description.toLowerCase().includes(q) ||
        t.threatActor?.toLowerCase().includes(q) ||
        t.mitigationStrategy.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['threatScore', 'confidenceScore', 'threatCode', 'name', 'type', 'severity', 'status', 'lastObservedAt'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'threatScore';
    const isAsc = params.sortOrder === 'asc';
    items.sort((a, b) => {
      const valA = (a as Record<string, unknown>)[sortField] ?? '';
      const valB = (b as Record<string, unknown>)[sortField] ?? '';
      if (valA < valB) return isAsc ? -1 : 1;
      if (valA > valB) return isAsc ? 1 : -1;
      return 0;
    });

    const paginated = paginateArray(items, params.page, params.limit);
    res.status(200).json({ success: true, data: paginated, timestamp: new Date().toISOString() });
  }

  public static async getThreatById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.threats.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Threat not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createThreat(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createThreatSchema.parse(req.body);
    const count = db.threats.countDocuments();
    const threatCode = generateThreatCode(count + 1);

    const newThreat: IThreat = {
      id: generateUUID(),
      threatCode,
      name: parsed.name,
      type: parsed.type,
      severity: parsed.severity,
      status: parsed.status || ThreatStatus.ACTIVE,
      threatScore: parsed.threatScore ?? 50,
      confidenceScore: parsed.confidenceScore ?? 80,
      originCountry: parsed.originCountry,
      threatActor: parsed.threatActor,
      description: parsed.description,
      mitreTactics: parsed.mitreTactics || [],
      mitreTechniques: parsed.mitreTechniques || [],
      mitreMappings: [],
      affectedAssetsCount: parsed.affectedAssetsCount || 0,
      indicatorsOfCompromise: parsed.indicatorsOfCompromise || [],
      mitigationStrategy: parsed.mitigationStrategy,
      assignedToId: parsed.assignedToId,
      assignedToName: parsed.assignedToName,
      firstDetectedAt: new Date().toISOString(),
      lastObservedAt: new Date().toISOString(),
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.threats.create(newThreat);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.THREAT_CREATE,
      module: 'THREATS',
      targetId: newThreat.id,
      description: `Registered new Threat [${newThreat.threatCode}]: ${newThreat.name}`
    });

    socketServer.broadcast({
      type: 'THREAT_CREATED',
      data: newThreat
    });

    res.status(201).json({ success: true, data: newThreat, message: 'Threat registered successfully' });
  }

  public static async updateThreat(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateThreatSchema.parse(req.body);
    const existing = db.threats.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Threat not found' });
      return;
    }

    const updated = db.threats.findByIdAndUpdate(String(req.params.id), parsed);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.THREAT_UPDATE,
      module: 'THREATS',
      targetId: existing.id,
      description: `Updated Threat [${existing.threatCode}]`
    });

    socketServer.broadcast({
      type: 'THREAT_UPDATED',
      data: updated
    });

    res.status(200).json({ success: true, data: updated, message: 'Threat updated successfully' });
  }

  public static async deleteThreat(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.threats.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Threat not found' });
      return;
    }

    db.threats.findByIdAndDelete(String(req.params.id));

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.THREAT_DELETE,
      module: 'THREATS',
      targetId: String(req.params.id),
      description: `Deleted Threat [${existing.threatCode}]: ${existing.name}`
    });

    socketServer.broadcast({
      type: 'THREAT_DELETED',
      data: { id: String(req.params.id) }
    });

    res.status(200).json({ success: true, message: 'Threat deleted successfully' });
  }
}

