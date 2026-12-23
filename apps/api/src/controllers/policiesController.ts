/**
 * @fileoverview SECUREGUARD Security Policies Controller
 * Policy document lifecycle, versioning, approval, and publishing.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createPolicySchema, updatePolicySchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, ISecurityPolicy, PolicyStatus } from '@secureguard/types';
import { generateUUID, paginateArray } from '@secureguard/utilities';
import { AuthenticatedRequest } from '../middleware/auth';

export class PoliciesController {
  public static async getPolicies(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.policies.all();

    const { category, status } = req.query;
    if (category && category !== 'ALL') items = items.filter(p => p.category === category);
    if (status && status !== 'ALL') items = items.filter(p => p.status === status);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(p =>
        (p.policyCode || '').toLowerCase().includes(q) ||
        (p.title || '').toLowerCase().includes(q) ||
        (p.category || '').toLowerCase().includes(q) ||
        (p.content || '').toLowerCase().includes(q) ||
        (p.ownerName || '').toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = new Set(['policyCode', 'title', 'category', 'version', 'status', 'effectiveDate', 'reviewDate', 'createdAt', 'updatedAt']);
    const sortField = params.sortBy && ALLOWED_SORT_FIELDS.has(params.sortBy) ? params.sortBy : 'effectiveDate';
    const isAsc = params.sortOrder === 'asc';
    items.sort((a, b) => {
      const valA = (a as any)[sortField] || '';
      const valB = (b as any)[sortField] || '';
      if (valA < valB) return isAsc ? -1 : 1;
      if (valA > valB) return isAsc ? 1 : -1;
      return 0;
    });

    const paginated = paginateArray(items, params.page, params.limit);
    res.status(200).json({ success: true, data: paginated, timestamp: new Date().toISOString() });
  }

  public static async getPolicyById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.policies.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Policy not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createPolicy(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createPolicySchema.parse(req.body);
    const count = db.policies.countDocuments();
    const safeCat = String(parsed.category || 'GEN').replace(/[^a-zA-Z0-9]/g, '').substring(0, 3).toUpperCase() || 'GEN';
    const policyCode = `POL-${safeCat}-${(count + 1).toString().padStart(3, '0')}`;

    const newPolicy: ISecurityPolicy = {
      id: generateUUID(),
      policyCode,
      title: parsed.title,
      category: parsed.category,
      version: parsed.version || '1.0',
      status: parsed.status || PolicyStatus.DRAFT,
      ownerId: req.user!.userId,
      ownerName: req.user!.email,
      scope: parsed.scope,
      content: parsed.content,
      effectiveDate: parsed.effectiveDate,
      reviewDate: parsed.reviewDate,
      changeLog: [
        {
          version: parsed.version || '1.0',
          changedBy: req.user!.email,
          changedAt: new Date().toISOString(),
          description: 'Initial draft created'
        }
      ],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.policies.create(newPolicy);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: 'POLICY_CREATE',
      module: 'POLICIES',
      targetId: newPolicy.id,
      description: `Drafted new Policy [${newPolicy.policyCode}]: ${newPolicy.title}`
    });

    res.status(201).json({ success: true, data: newPolicy, message: 'Policy created successfully' });
  }

  public static async updatePolicy(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updatePolicySchema.parse(req.body);
    const existing = db.policies.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Policy not found' });
      return;
    }

    const updated = db.policies.findByIdAndUpdate(String(req.params.id), parsed);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.POLICY_UPDATE,
      module: 'POLICIES',
      targetId: existing.id,
      description: `Updated Policy [${existing.policyCode}]`
    });

    res.status(200).json({ success: true, data: updated, message: 'Policy updated successfully' });
  }

  public static async deletePolicy(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.policies.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Policy not found' });
      return;
    }

    db.policies.findByIdAndDelete(String(req.params.id));
    res.status(200).json({ success: true, message: 'Policy deleted successfully' });
  }
}
