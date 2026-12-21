/**
 * @fileoverview SECUREGUARD Compliance Controller
 * Regulatory frameworks (ISO 27001, NIST CSF, SOC 2, GDPR, PCI DSS), controls, and evidence.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { updateControlSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { IComplianceControl, IComplianceEvidence } from '@secureguard/types';
import { generateUUID, paginateArray } from '@secureguard/utilities';
import path from 'path';
import { AuthenticatedRequest } from '../middleware/auth';

export class ComplianceController {
  public static async getControls(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.complianceControls.all();

    const { standard, status, domain } = req.query;
    if (standard && standard !== 'ALL') items = items.filter(c => c.standard === standard);
    if (status && status !== 'ALL') items = items.filter(c => c.status === status);
    if (domain && domain !== 'ALL') items = items.filter(c => c.domain === domain);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(c =>
        c.controlId.toLowerCase().includes(q) ||
        c.name.toLowerCase().includes(q) ||
        c.description.toLowerCase().includes(q) ||
        c.domain.toLowerCase().includes(q) ||
        c.standard.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['complianceScore', 'controlId', 'name', 'standard', 'domain', 'status', 'lastAssessedDate'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'complianceScore';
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

  public static async getControlById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.complianceControls.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Compliance control not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async updateControl(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateControlSchema.parse(req.body);
    const existing = db.complianceControls.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Control not found' });
      return;
    }

    const updated = db.complianceControls.findByIdAndUpdate(String(req.params.id), {
      ...parsed,
      lastAssessedDate: new Date().toISOString()
    });

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: 'COMPLIANCE_UPDATE',
      module: 'COMPLIANCE',
      targetId: existing.id,
      description: `Updated Compliance Control [${existing.controlId}] to [${parsed.status}]`
    });

    res.status(200).json({ success: true, data: updated, message: 'Control status updated' });
  }

  public static async uploadEvidence(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.complianceControls.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Control not found' });
      return;
    }

    const rawTitle = typeof req.body?.title === 'string' ? req.body.title.trim() : '';
    const rawFileName = typeof req.body?.fileName === 'string' ? req.body.fileName.trim() : '';
    const safeFileName = path.basename(rawFileName || 'evidence_artifact.pdf').replace(/[^a-zA-Z0-9._-]/g, '_');

    const newEvidence: IComplianceEvidence = {
      id: generateUUID(),
      title: rawTitle || 'Audit Evidence Document',
      fileName: safeFileName || 'evidence_artifact.pdf',
      uploadedBy: req.user!.email,
      uploadedAt: new Date().toISOString(),
      status: 'VALID',
      validUntil: new Date(Date.now() + 180 * 86400 * 1000).toISOString()
    };

    const currentEvidence = Array.isArray(existing.evidenceItems) ? existing.evidenceItems : [];
    const updated = db.complianceControls.findByIdAndUpdate(String(req.params.id), {
      evidenceItems: [...currentEvidence, newEvidence]
    });

    res.status(201).json({ success: true, data: updated, message: 'Evidence attached successfully' });
  }
}

