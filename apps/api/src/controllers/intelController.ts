/**
 * @fileoverview SECUREGUARD Threat Intelligence & IOCs Controller
 * Indicator of Compromise (IOC) management, threat scoring, and adversary profiles.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createIOCSchema, updateIOCSchema, queryParamsSchema } from '@secureguard/validation';
import { ThreatIntelligenceService } from '@secureguard/threat-intelligence-service';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IThreatIndicator } from '@secureguard/types';
import { generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class IntelController {
  public static async getIndicators(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.threatIndicators.all();

    const { type, threatType, minScore } = req.query;
    if (type && type !== 'ALL') items = items.filter(i => i.type === type);
    if (threatType && threatType !== 'ALL') items = items.filter(i => i.threatType === threatType);
    if (minScore !== undefined && String(minScore).trim() !== '') {
      const parsedMin = Number(minScore);
      if (!Number.isFinite(parsedMin) || parsedMin < 0 || parsedMin > 100) {
        res.status(400).json({ success: false, error: 'minScore must be a number between 0 and 100' });
        return;
      }
      items = items.filter(i => i.threatScore >= parsedMin);
    }

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(i =>
        i.iocCode.toLowerCase().includes(q) ||
        i.value.toLowerCase().includes(q) ||
        i.description.toLowerCase().includes(q) ||
        i.threatActor?.toLowerCase().includes(q) ||
        i.malwareFamily?.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['threatScore', 'confidenceScore', 'iocCode', 'value', 'type', 'threatType', 'lastSeen', 'firstSeen'];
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

  public static async getIndicatorById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.threatIndicators.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Indicator not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createIndicator(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createIOCSchema.parse(req.body);
    const count = db.threatIndicators.countDocuments();
    const iocCode = `IOC-${(count + 1).toString().padStart(4, '0')}`;

    const newIOC: IThreatIndicator = {
      id: generateUUID(),
      iocCode,
      value: parsed.value,
      type: parsed.type,
      threatType: parsed.threatType,
      threatScore: parsed.threatScore ?? 60,
      confidenceScore: parsed.confidenceScore ?? 80,
      threatActor: parsed.threatActor,
      malwareFamily: parsed.malwareFamily,
      source: parsed.source || 'Internal SOC Hunting',
      description: parsed.description,
      isActive: parsed.isActive !== undefined ? parsed.isActive : true,
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      mitreTechniques: parsed.mitreTechniques || [],
      tags: parsed.tags || [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.threatIndicators.create(newIOC);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: 'IOC_CREATE',
      module: 'INTEL',
      targetId: newIOC.id,
      description: `Added IOC [${newIOC.iocCode}]: ${newIOC.value}`
    });

    socketServer.broadcast({ type: 'IOC_CREATED', data: newIOC });
    res.status(201).json({ success: true, data: newIOC, message: 'Indicator registered' });
  }

  public static async updateIndicator(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateIOCSchema.parse(req.body);
    const existing = db.threatIndicators.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Indicator not found' });
      return;
    }

    const updated = db.threatIndicators.findByIdAndUpdate(String(req.params.id), parsed);
    socketServer.broadcast({ type: 'IOC_UPDATED', data: updated });
    res.status(200).json({ success: true, data: updated, message: 'Indicator updated' });
  }

  public static async deleteIndicator(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.threatIndicators.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Indicator not found' });
      return;
    }

    db.threatIndicators.findByIdAndDelete(String(req.params.id));
    socketServer.broadcast({ type: 'IOC_DELETED', data: { id: String(req.params.id) } });
    res.status(200).json({ success: true, message: 'Indicator deleted' });
  }

  public static async getThreatActors(req: AuthenticatedRequest, res: Response): Promise<void> {
    const actors = ThreatIntelligenceService.getThreatActors();
    res.status(200).json({ success: true, data: actors, timestamp: new Date().toISOString() });
  }
}

