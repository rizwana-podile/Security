/**
 * @fileoverview SECUREGUARD Vulnerability Management Controller
 * CVSS v3.1 scoring, asset mapping, remediation tracking, and patch status.
 */

import { Request, Response } from 'express';
import { db } from '@secureguard/database';
import { createVulnerabilitySchema, updateVulnerabilitySchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IVulnerability, VulnerabilityStatus } from '@secureguard/types';
import { calculateCVSSv31, getCVSSSeverity, generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class VulnerabilitiesController {
  public static async getVulnerabilities(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.vulnerabilities.all();

    const { severity, status, minCvss, maxCvss } = req.query;
    if (severity && severity !== 'ALL') items = items.filter(v => v.severity === severity);
    if (status && status !== 'ALL') items = items.filter(v => v.status === status);
    let parsedMinCvss: number | null = null;
    let parsedMaxCvss: number | null = null;
    if (minCvss !== undefined && String(minCvss).trim() !== '') {
      parsedMinCvss = Number(minCvss);
      if (!Number.isFinite(parsedMinCvss) || parsedMinCvss < 0 || parsedMinCvss > 10) {
        res.status(400).json({ success: false, error: 'minCvss must be a number between 0 and 10' });
        return;
      }
      items = items.filter(v => v.cvssScore >= parsedMinCvss!);
    }
    if (maxCvss !== undefined && String(maxCvss).trim() !== '') {
      parsedMaxCvss = Number(maxCvss);
      if (!Number.isFinite(parsedMaxCvss) || parsedMaxCvss < 0 || parsedMaxCvss > 10) {
        res.status(400).json({ success: false, error: 'maxCvss must be a number between 0 and 10' });
        return;
      }
      items = items.filter(v => v.cvssScore <= parsedMaxCvss!);
    }
    if (parsedMinCvss !== null && parsedMaxCvss !== null && parsedMinCvss > parsedMaxCvss) {
      res.status(400).json({ success: false, error: 'minCvss cannot be greater than maxCvss' });
      return;
    }

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(v =>
        v.cveId.toLowerCase().includes(q) ||
        v.title.toLowerCase().includes(q) ||
        v.description.toLowerCase().includes(q) ||
        v.affectedAssetName.toLowerCase().includes(q) ||
        v.remediationSteps.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['cvssScore', 'cveId', 'title', 'severity', 'status', 'detectedDate', 'dueDate', 'epssScore'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'cvssScore';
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

  public static async getVulnerabilityById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.vulnerabilities.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Vulnerability record not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async calculateCVSS(req: Request, res: Response): Promise<void> {
    try {
      const result = calculateCVSSv31(req.body);
      const severity = getCVSSSeverity(result.baseScore);
      res.status(200).json({
        success: true,
        data: {
          ...result,
          severity
        },
        timestamp: new Date().toISOString()
      });
    } catch (err: any) {
      res.status(400).json({ success: false, error: err.message });
    }
  }

  public static async createVulnerability(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createVulnerabilitySchema.parse(req.body);

    const newVuln: IVulnerability = {
      id: generateUUID(),
      cveId: parsed.cveId,
      cweId: parsed.cweId,
      title: parsed.title,
      description: parsed.description,
      cvssScore: parsed.cvssScore,
      cvssDetails: parsed.cvssDetails as any,
      severity: parsed.severity,
      status: parsed.status || VulnerabilityStatus.OPEN,
      affectedAssetId: parsed.affectedAssetId,
      affectedAssetName: parsed.affectedAssetName,
      affectedAssetIp: parsed.affectedAssetIp,
      detectedDate: new Date().toISOString(),
      dueDate: parsed.dueDate,
      assignedPersonId: parsed.assignedPersonId,
      assignedPersonName: parsed.assignedPersonName,
      remediationSteps: parsed.remediationSteps,
      patchVersion: parsed.patchVersion,
      exploitAvailable: parsed.exploitAvailable || false,
      epssScore: parsed.epssScore,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.vulnerabilities.create(newVuln);

    // Update asset open vulnerability counter
    const asset = db.assets.findById(parsed.affectedAssetId);
    if (asset) {
      db.assets.findByIdAndUpdate(asset.id, {
        openVulnerabilitiesCount: (asset.openVulnerabilitiesCount || 0) + 1,
        securityScore: Math.max(20, (asset.securityScore || 85) - 5)
      });
    }

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.VULNERABILITY_CREATE,
      module: 'VULNERABILITIES',
      targetId: newVuln.id,
      description: `Mapped Vulnerability [${newVuln.cveId}] to asset [${newVuln.affectedAssetName}]`
    });

    socketServer.broadcast({
      type: 'VULNERABILITY_CREATED',
      data: newVuln
    });

    res.status(201).json({ success: true, data: newVuln, message: 'Vulnerability mapped successfully' });
  }

  public static async updateVulnerability(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateVulnerabilitySchema.parse(req.body);
    const existing = db.vulnerabilities.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Vulnerability record not found' });
      return;
    }

    const updated = db.vulnerabilities.findByIdAndUpdate(String(req.params.id), parsed as any);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.VULNERABILITY_UPDATE,
      module: 'VULNERABILITIES',
      targetId: existing.id,
      description: `Updated Vulnerability [${existing.cveId}] on [${existing.affectedAssetName}]`
    });

    socketServer.broadcast({
      type: 'VULNERABILITY_UPDATED',
      data: updated
    });

    res.status(200).json({ success: true, data: updated, message: 'Vulnerability record updated' });
  }

  public static async deleteVulnerability(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.vulnerabilities.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Vulnerability record not found' });
      return;
    }

    db.vulnerabilities.findByIdAndDelete(String(req.params.id));

    if (existing.affectedAssetId) {
      const asset = db.assets.findById(existing.affectedAssetId);
      if (asset) {
        db.assets.findByIdAndUpdate(asset.id, {
          openVulnerabilitiesCount: Math.max(0, (asset.openVulnerabilitiesCount || 0) - 1)
        });
      }
    }

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.VULNERABILITY_DELETE,
      module: 'VULNERABILITIES',
      targetId: String(req.params.id),
      description: `Deleted Vulnerability record [${existing.cveId}]`
    });

    socketServer.broadcast({
      type: 'VULNERABILITY_DELETED',
      data: { id: String(req.params.id) }
    });

    res.status(200).json({ success: true, message: 'Vulnerability deleted successfully' });
  }
}

