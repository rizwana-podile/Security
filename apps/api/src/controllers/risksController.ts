/**
 * @fileoverview SECUREGUARD Risk Management Controller
 * 5x5 Likelihood vs Impact scoring, residual risk calculation, and mitigation tracking.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createRiskSchema, updateRiskSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { evaluateRisk, generateUUID, paginateArray } from '@secureguard/utilities';
import { AuditAction, IRisk, RiskStatus } from '@secureguard/types';
import { AuthenticatedRequest } from '../middleware/auth';

export class RisksController {
  public static async getRisks(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.risks.all();

    const { category, riskLevel, status } = req.query;
    if (category && category !== 'ALL') items = items.filter(r => r.category === category);
    if (riskLevel && riskLevel !== 'ALL') items = items.filter(r => r.riskLevel === riskLevel);
    if (status && status !== 'ALL') items = items.filter(r => r.status === status);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(r =>
        (r.riskCode || '').toLowerCase().includes(q) ||
        (r.title || '').toLowerCase().includes(q) ||
        (r.category || '').toLowerCase().includes(q) ||
        (r.description || '').toLowerCase().includes(q) ||
        (r.riskOwnerName || '').toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = new Set(['riskCode', 'title', 'category', 'riskLevel', 'status', 'likelihood', 'impact', 'inherentRiskScore', 'residualRiskScore', 'targetDate', 'createdAt', 'updatedAt']);
    const sortField = params.sortBy && ALLOWED_SORT_FIELDS.has(params.sortBy) ? params.sortBy : 'residualRiskScore';
    const isAsc = params.sortOrder === 'asc';
    items.sort((a, b) => {
      const valA = (a as any)[sortField] || 0;
      const valB = (b as any)[sortField] || 0;
      if (valA < valB) return isAsc ? -1 : 1;
      if (valA > valB) return isAsc ? 1 : -1;
      return 0;
    });

    const paginated = paginateArray(items, params.page, params.limit);
    res.status(200).json({ success: true, data: paginated, timestamp: new Date().toISOString() });
  }

  public static async getRiskById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.risks.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Risk not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createRisk(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createRiskSchema.parse(req.body);
    const count = db.risks.countDocuments();
    const riskCode = `RSK-${(count + 1).toString().padStart(4, '0')}`;

    const evaluated = evaluateRisk(parsed.likelihood, parsed.impact, parsed.mitigationProgress || 0);

    const newRisk: IRisk = {
      id: generateUUID(),
      riskCode,
      title: parsed.title,
      category: parsed.category,
      description: parsed.description,
      likelihood: parsed.likelihood,
      impact: parsed.impact,
      inherentRiskScore: evaluated.inherentScore,
      residualRiskScore: evaluated.residualScore,
      riskLevel: evaluated.riskLevel,
      riskOwnerId: parsed.riskOwnerId,
      riskOwnerName: parsed.riskOwnerName,
      status: parsed.status || RiskStatus.IDENTIFIED,
      mitigationStrategy: parsed.mitigationStrategy,
      mitigationProgress: parsed.mitigationProgress || 0,
      targetDate: parsed.targetDate,
      reviewFrequencyMonths: parsed.reviewFrequencyMonths || 6,
      affectedAssets: parsed.affectedAssets || [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.risks.create(newRisk);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: 'RISK_CREATE',
      module: 'RISK',
      targetId: newRisk.id,
      description: `Created Risk [${newRisk.riskCode}] (Residual Score: ${newRisk.residualRiskScore})`
    });

    res.status(201).json({ success: true, data: newRisk, message: 'Risk registered successfully' });
  }

  public static async updateRisk(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateRiskSchema.parse(req.body);
    const existing = db.risks.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Risk not found' });
      return;
    }

    const likelihood = parsed.likelihood !== undefined ? parsed.likelihood : existing.likelihood;
    const impact = parsed.impact !== undefined ? parsed.impact : existing.impact;
    const progress = parsed.mitigationProgress !== undefined ? parsed.mitigationProgress : existing.mitigationProgress;

    const evaluated = evaluateRisk(likelihood, impact, progress);

    const updated = db.risks.findByIdAndUpdate(String(req.params.id), {
      ...parsed,
      inherentRiskScore: evaluated.inherentScore,
      residualRiskScore: evaluated.residualScore,
      riskLevel: evaluated.riskLevel
    });

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.RISK_UPDATE,
      module: 'RISK',
      targetId: existing.id,
      description: `Updated Risk [${existing.riskCode}]`
    });

    res.status(200).json({ success: true, data: updated, message: 'Risk updated successfully' });
  }

  public static async deleteRisk(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.risks.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Risk not found' });
      return;
    }

    db.risks.findByIdAndDelete(String(req.params.id));
    res.status(200).json({ success: true, message: 'Risk deleted successfully' });
  }
}
