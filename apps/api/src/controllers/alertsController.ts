/**
 * @fileoverview SECUREGUARD Security Alerts Controller
 * Alert triage workflow: acknowledge, investigate, escalate to incident, resolve.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { createAlertSchema, updateAlertSchema, queryParamsSchema } from '@secureguard/validation';
import { AuditService } from '@secureguard/audit-service';
import { notificationService } from '@secureguard/notification-service';
import {
  AuditAction,
  ISecurityAlert,
  AlertStatus,
  IIncident,
  IncidentStatus,
  IncidentSeverity,
  IncidentPriority,
  IncidentCategory,
  NotificationCategory,
  NotificationPriority
} from '@secureguard/types';
import { generateAlertNumber, generateIncidentNumber, generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class AlertsController {
  public static async getAlerts(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.alerts.all();

    const { severity, status, source } = req.query;
    if (severity && severity !== 'ALL') items = items.filter(a => a.severity === severity);
    if (status && status !== 'ALL') items = items.filter(a => a.status === status);
    if (source && source !== 'ALL') items = items.filter(a => a.source === source);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(a =>
        a.alertNumber.toLowerCase().includes(q) ||
        a.title.toLowerCase().includes(q) ||
        a.description.toLowerCase().includes(q) ||
        a.source.toLowerCase().includes(q) ||
        a.associatedAssetName?.toLowerCase().includes(q)
      );
    }

    const ALLOWED_SORT_FIELDS = ['timestamp', 'severity', 'status', 'alertNumber', 'title', 'source', 'createdAt'];
    const sortField = ALLOWED_SORT_FIELDS.includes(String(params.sortBy || '')) ? String(params.sortBy) : 'timestamp';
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

  public static async getAlertById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.alerts.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Alert not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async createAlert(req: AuthenticatedRequest, res: Response): Promise<void> {
    const parsed = createAlertSchema.parse(req.body);
    const count = db.alerts.countDocuments();
    const alertNumber = generateAlertNumber(count + 1);

    const newAlert: ISecurityAlert = {
      id: generateUUID(),
      alertNumber,
      title: parsed.title,
      description: parsed.description,
      severity: parsed.severity,
      status: parsed.status || AlertStatus.NEW,
      source: parsed.source,
      sourceIp: parsed.sourceIp,
      destinationIp: parsed.destinationIp,
      destinationPort: parsed.destinationPort,
      associatedAssetId: parsed.associatedAssetId,
      associatedAssetName: parsed.associatedAssetName,
      mitreTactic: parsed.mitreTactic,
      mitreTechnique: parsed.mitreTechnique,
      timestamp: new Date().toISOString(),
      rawPayload: parsed.rawPayload,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.alerts.create(newAlert);

    // If critical, broadcast notification
    if (newAlert.severity === 'Critical') {
      await notificationService.broadcast({
        title: `CRITICAL ALERT: ${newAlert.title}`,
        message: `High severity alert triggered from ${newAlert.source}`,
        category: NotificationCategory.ALERT,
        priority: NotificationPriority.URGENT,
        actionLink: `/alerts`
      });
    }

    socketServer.broadcast({
      type: 'ALERT_TRIGGERED',
      data: newAlert
    });

    res.status(201).json({ success: true, data: newAlert, message: 'Alert created successfully' });
  }

  public static async acknowledgeAlert(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.alerts.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Alert not found' });
      return;
    }

    const updated = db.alerts.findByIdAndUpdate(String(req.params.id), {
      status: AlertStatus.ACKNOWLEDGED,
      acknowledgedAt: new Date().toISOString(),
      assignedAnalystId: req.user!.userId,
      assignedAnalystName: req.user!.email
    });

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.ALERT_ACKNOWLEDGE,
      module: 'ALERTS',
      targetId: existing.id,
      description: `Acknowledged Alert [${existing.alertNumber}]`
    });

    socketServer.broadcast({
      type: 'ALERT_UPDATED',
      data: updated
    });

    res.status(200).json({ success: true, data: updated, message: 'Alert acknowledged' });
  }

  public static async escalateAlert(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.alerts.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Alert not found' });
      return;
    }
    if (existing.status === AlertStatus.ESCALATED) {
      res.status(409).json({ success: false, error: 'Alert has already been escalated to an incident' });
      return;
    }
    if (existing.status === AlertStatus.RESOLVED) {
      res.status(409).json({ success: false, error: 'Cannot escalate a resolved alert' });
      return;
    }

    // Auto-create an Incident from this alert!
    const incCount = db.incidents.countDocuments();
    const incNumber = generateIncidentNumber(incCount + 1);

    const newIncident: IIncident = {
      id: generateUUID(),
      incidentNumber: incNumber,
      title: `[Escalated Alert ${existing.alertNumber}] ${existing.title}`,
      description: existing.description,
      category: IncidentCategory.UNAUTHORIZED_ACCESS,
      severity: existing.severity === 'Critical' ? IncidentSeverity.CRITICAL : IncidentSeverity.HIGH,
      priority: IncidentPriority.P1,
      status: IncidentStatus.ASSIGNED,
      affectedAssetId: existing.associatedAssetId,
      affectedAssetName: existing.associatedAssetName,
      source: `Escalated from ${existing.source} (${existing.alertNumber})`,
      assignedAnalystId: req.user!.userId,
      assignedAnalystName: req.user!.email,
      reportedById: req.user!.userId,
      reportedByName: req.user!.email,
      detectionTime: existing.timestamp,
      impactAssessment: 'Escalated alert requiring immediate Tier 2 / Incident Response containment.',
      notes: `Triggered from security alert payload. Source IP: ${existing.sourceIp || 'N/A'}.`,
      tags: ['escalated-alert', existing.severity.toLowerCase()],
      timeline: [
        {
          id: generateUUID(),
          timestamp: new Date().toISOString(),
          author: req.user!.email,
          action: 'ESCALATED_FROM_ALERT',
          description: `Incident automatically spawned via escalation of Alert ${existing.alertNumber}`
        }
      ],
      comments: [],
      evidence: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };

    db.incidents.create(newIncident);

    // Update alert status
    const updatedAlert = db.alerts.findByIdAndUpdate(String(req.params.id), {
      status: AlertStatus.ESCALATED,
      escalatedToIncidentId: newIncident.id
    });

    await AuditService.log({
      userId: req.user!.userId,
      userName: req.user!.email,
      userRole: req.user!.role,
      action: AuditAction.ALERT_ESCALATE,
      module: 'ALERTS',
      targetId: existing.id,
      description: `Escalated Alert [${existing.alertNumber}] into Incident [${newIncident.incidentNumber}]`
    });

    socketServer.broadcast({ type: 'ALERT_UPDATED', data: updatedAlert });
    socketServer.broadcast({ type: 'INCIDENT_CREATED', data: newIncident });

    res.status(200).json({
      success: true,
      data: {
        alert: updatedAlert,
        incident: newIncident
      },
      message: `Alert escalated to Incident ${newIncident.incidentNumber}`
    });
  }

  public static async resolveAlert(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.alerts.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Alert not found' });
      return;
    }
    if (existing.status === AlertStatus.RESOLVED) {
      res.status(409).json({ success: false, error: 'Alert is already resolved' });
      return;
    }

    const updated = db.alerts.findByIdAndUpdate(String(req.params.id), {
      status: AlertStatus.RESOLVED,
      resolvedAt: new Date().toISOString()
    });

    socketServer.broadcast({ type: 'ALERT_UPDATED', data: updated });
    res.status(200).json({ success: true, data: updated, message: 'Alert resolved' });
  }

  public static async deleteAlert(req: AuthenticatedRequest, res: Response): Promise<void> {
    const existing = db.alerts.findById(String(req.params.id));
    if (!existing) {
      res.status(404).json({ success: false, error: 'Alert not found' });
      return;
    }

    db.alerts.findByIdAndDelete(String(req.params.id));
    socketServer.broadcast({ type: 'ALERT_DELETED', data: { id: String(req.params.id) } });
    res.status(200).json({ success: true, message: 'Alert deleted successfully' });
  }
}

