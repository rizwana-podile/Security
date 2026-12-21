/**
 * @fileoverview SECUREGUARD Asset Management Controller
 * Inventory CRUD, endpoint security metrics, criticality tiers, and health status.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createAssetSchema, updateAssetSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { AuditAction, IAsset, AssetStatus } from '@secureguard/types';
import { generateAssetTag, generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class AssetsController {
  public static async getAssets(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.assets.all();

    const { type, criticality, status } = req.query;
    if (type && type !== 'ALL') items = items.filter(a => a.type === type);
    if (criticality && criticality !== 'ALL') items = items.filter(a => a.criticality === criticality);
    if (status && status !== 'ALL') items = items.filter(a => a.status === status);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(a =>
        a.assetTag.toLowerCase().includes(q) ||
        a.name.toLowerCase().includes(q) ||
        a.ipAddress.includes(q) ||
        a.location.toLowerCase().includes(q) ||
        a.ownerDepartment.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['securityScore', 'name', 'assetTag', 'type', 'criticality', 'status', 'openVulnerabilitiesCount', 'createdAt'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'securityScore';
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

  public static async getAssetById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.assets.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Asset not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createAsset(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createAssetSchema.parse(req.body);
    const count = db.assets.countDocuments();
    const assetTag = generateAssetTag(parsed.type, count + 1);

    const newAsset: IAsset = {
      id: generateUUID(),
      assetTag,
      name: parsed.name,
      type: parsed.type,
      operatingSystem: parsed.operatingSystem,
      osVersion: parsed.osVersion,
      ipAddress: parsed.ipAddress,
      macAddress: parsed.macAddress,
      location: parsed.location,
      ownerDepartment: parsed.ownerDepartment,
      ownerId: parsed.ownerId,
      ownerName: parsed.ownerName,
      criticality: parsed.criticality,
      status: parsed.status || AssetStatus.ONLINE,
      securityScore: parsed.securityScore ?? 85,
      openVulnerabilitiesCount: 0,
      activeIncidentsCount: 0,
      installedSoftware: ['CrowdStrike Falcon', 'Splunk Forwarder'],
      lastScanDate: new Date().toISOString(),
      isProtected: parsed.isProtected !== undefined ? parsed.isProtected : true,
      edrAgentVersion: parsed.edrAgentVersion || '7.14.18204.0',
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.assets.create(newAsset);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.ASSET_CREATE,
      module: 'ASSETS',
      targetId: newAsset.id,
      description: `Enrolled new Asset [${newAsset.assetTag}]: ${newAsset.name}`
    });

    socketServer.broadcast({
      type: 'ASSET_CREATED',
      data: newAsset
    });

    res.status(201).json({ success: true, data: newAsset, message: 'Asset enrolled successfully' });
  }

  public static async updateAsset(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateAssetSchema.parse(req.body);
    const existing = db.assets.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Asset not found' });
      return;
    }

    const updated = db.assets.findByIdAndUpdate(String(req.params.id), parsed);

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.ASSET_UPDATE,
      module: 'ASSETS',
      targetId: existing.id,
      description: `Updated Asset [${existing.assetTag}]`
    });

    socketServer.broadcast({
      type: 'ASSET_UPDATED',
      data: updated
    });

    res.status(200).json({ success: true, data: updated, message: 'Asset updated successfully' });
  }

  public static async deleteAsset(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.assets.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Asset not found' });
      return;
    }

    db.assets.findByIdAndDelete(String(req.params.id));

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.ASSET_DELETE,
      module: 'ASSETS',
      targetId: String(req.params.id),
      description: `Decommissioned Asset [${existing.assetTag}]: ${existing.name}`
    });

    socketServer.broadcast({
      type: 'ASSET_DELETED',
      data: { id: String(req.params.id) }
    });

    res.status(200).json({ success: true, message: 'Asset deleted successfully' });
  }
}

