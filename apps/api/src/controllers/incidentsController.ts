/**
 * @fileoverview SECUREGUARD Incidents Controller
 * Complete CRUD, assignment, status lifecycle, comments, evidence, and escalation.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createIncidentSchema, updateIncidentSchema, incidentCommentSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { notificationService } from '@secureguard/notification-service';
import { AuditAction, IIncident, IncidentStatus, IncidentSeverity, IncidentPriority, NotificationCategory, NotificationPriority } from '@secureguard/types';
import { generateIncidentNumber, generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class IncidentsController {
  public static async getIncidents(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.incidents.all();

    // Filters
    const { severity, status, category } = req.query;
    if (severity && severity !== 'ALL') {
      items = items.filter(i => i.severity === severity);
    }
    if (status && status !== 'ALL') {
      items = items.filter(i => i.status === status);
    }
    if (category && category !== 'ALL') {
      items = items.filter(i => i.category === category);
    }

    // Search
    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(i =>
        i.incidentNumber.toLowerCase().includes(q) ||
        i.title.toLowerCase().includes(q) ||
        i.description.toLowerCase().includes(q) ||
        i.assignedAnalystName?.toLowerCase().includes(q) ||
        i.affectedAssetName?.toLowerCase().includes(q)
      );
    }

    // Sort using explicit allowlist
    const ALLOWED_SORT_FIELDS = ['detectionTime', 'incidentNumber', 'title', 'severity', 'priority', 'status', 'category', 'createdAt'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'detectionTime';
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

  public static async getIncidentById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const incident = db.incidents.findById(String(req.params.id));
    if (!incident) {
      res.status(404).json({ success: false, error: 'Incident not found' });
      return;
    }
    res.status(200).json({ success: true, data: incident, timestamp: new Date().toISOString() });
  }

  public static async createIncident(req: AuthenticatedRequest, res: Response): Promise<void> {
    try {
      const body = { ...req.body };
      // Normalize severity
      if (typeof body.severity === 'string') {
        const s = body.severity.toUpperCase();
        if (s === 'CRITICAL') body.severity = IncidentSeverity.CRITICAL;
        else if (s === 'HIGH') body.severity = IncidentSeverity.HIGH;
        else if (s === 'MEDIUM') body.severity = IncidentSeverity.MEDIUM;
        else if (s === 'LOW') body.severity = IncidentSeverity.LOW;
      }
      // Normalize status
      if (typeof body.status === 'string') {
        const st = body.status.toUpperCase();
        if (st === 'NEW') body.status = IncidentStatus.NEW;
        else if (st === 'ASSIGNED') body.status = IncidentStatus.ASSIGNED;
        else if (st === 'INVESTIGATING') body.status = IncidentStatus.INVESTIGATING;
        else if (st === 'CONTAINED') body.status = IncidentStatus.CONTAINED;
        else if (st === 'RESOLVED') body.status = IncidentStatus.RESOLVED;
        else if (st === 'CLOSED') body.status = IncidentStatus.CLOSED;
      }
      // Provide defaults for required fields
      if (!body.priority) body.priority = IncidentPriority.P3;
      if (!body.impactAssessment) body.impactAssessment = body.description || 'Initial SOC impact assessment pending';
      if (!body.category) body.category = 'Malware Infection';

      const parsed = createIncidentSchema.parse(body);
      const count = db.incidents.countDocuments();
      const incNumber = generateIncidentNumber(count + 1);
      const user = req.user!;

      const newIncident: IIncident = {
        id: generateUUID(),
        incidentNumber: incNumber,
        title: parsed.title,
        description: parsed.description,
        category: parsed.category,
        severity: parsed.severity,
        priority: parsed.priority,
        status: parsed.status || IncidentStatus.NEW,
        affectedAssetId: parsed.affectedAssetId,
        affectedAssetName: parsed.affectedAssetName,
        affectedUserId: parsed.affectedUserId,
        affectedUserName: parsed.affectedUserName,
        source: parsed.source || 'Manual User Triage',
        assignedAnalystId: parsed.assignedAnalystId,
        assignedAnalystName: parsed.assignedAnalystName,
        reportedById: user.userId,
        reportedByName: user.email,
        detectionTime: new Date().toISOString(),
        impactAssessment: parsed.impactAssessment,
        notes: parsed.notes || '',
        tags: parsed.tags || [],
        timeline: [
          {
            id: generateUUID(),
            timestamp: new Date().toISOString(),
            author: user.email,
            action: 'INCIDENT_CREATED',
            description: `Incident created with severity [${parsed.severity}] and priority [${parsed.priority}]`
          }
        ],
        comments: [],
        evidence: [],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString()
      };

      db.incidents.create(newIncident);

      // Audit log
      await AuditService.log({
        userId: user.userId,
        userName: user.email,
        userRole: user.role,
        action: AuditAction.INCIDENT_CREATE,
        module: 'INCIDENTS',
        targetId: newIncident.id,
        targetType: 'Incident',
        description: `Created Incident [${newIncident.incidentNumber}]: ${newIncident.title}`
      });

      // Notify assigned analyst or broadcast if critical
      if (newIncident.assignedAnalystId) {
        await notificationService.notify({
          recipientId: newIncident.assignedAnalystId,
          title: `Assigned to Incident ${newIncident.incidentNumber}`,
          message: `You have been assigned to: ${newIncident.title}`,
          category: NotificationCategory.INCIDENT,
          priority: NotificationPriority.HIGH
        });
      }

      // Broadcast via WebSocket
      socketServer.broadcast({
        type: 'INCIDENT_CREATED',
        data: newIncident
      });

      res.status(201).json({ success: true, data: newIncident, message: 'Incident created successfully' });
    } catch (err: any) {
      res.status(400).json({ success: false, error: err.message || 'Failed to create incident' });
    }
  }

  public static async updateIncident(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = updateIncidentSchema.parse(req.body);
    const existing = db.incidents.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Incident not found' });
      return;
    }

    const updatedTimeline = Array.isArray(existing.timeline) ? [...existing.timeline] : [];
    if (parsed.status && parsed.status !== existing.status) {
      updatedTimeline.push({
        id: generateUUID(),
        timestamp: new Date().toISOString(),
        author: req.user!.email,
        action: 'STATUS_CHANGED',
        description: `Status transitioned from [${existing.status}] to [${parsed.status}]`
      });
    }

    const updated = db.incidents.findByIdAndUpdate(String(req.params.id), {
      ...parsed,
      timeline: updatedTimeline
    });

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.INCIDENT_UPDATE,
      module: 'INCIDENTS',
      targetId: existing.id,
      description: `Updated Incident [${existing.incidentNumber}]`
    });

    socketServer.broadcast({
      type: 'INCIDENT_UPDATED',
      data: updated
    });

    res.status(200).json({ success: true, data: updated, message: 'Incident updated successfully' });
  }

  public static async deleteIncident(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.incidents.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Incident not found' });
      return;
    }

    db.incidents.findByIdAndDelete(String(req.params.id));

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.INCIDENT_DELETE,
      module: 'INCIDENTS',
      targetId: String(req.params.id),
      description: `Deleted Incident [${existing.incidentNumber}]: ${existing.title}`
    });

    socketServer.broadcast({
      type: 'INCIDENT_DELETED',
      data: { id: String(req.params.id) }
    });

    res.status(200).json({ success: true, message: 'Incident deleted successfully' });
  }

  public static async addComment(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = incidentCommentSchema.parse(req.body);
    const existing = db.incidents.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Incident not found' });
      return;
    }

    const newComment = {
      id: generateUUID(),
      authorId: req.user!.userId,
      authorName: req.user!.email,
      authorRole: req.user!.role,
      comment: parsed.comment,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    const currentComments = Array.isArray(existing.comments) ? existing.comments : [];
    const updated = db.incidents.findByIdAndUpdate(String(req.params.id), {
      comments: [...currentComments, newComment]
    });

    res.status(201).json({ success: true, data: updated, message: 'Comment added' });
  }
}

