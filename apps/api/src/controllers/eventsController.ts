/**
 * @fileoverview SECUREGUARD SIEM & Security Events Controller
 * High-speed telemetry ingestion, log search, multi-factor filtering, and live event querying.
 */

import crypto from 'crypto';
import { Response } from 'express';
import { db } from '@secureguard/database';
import { queryParamsSchema } from '@secureguard/validation';
import { AlertSeverity, ISecurityEvent } from '@secureguard/types';
import { generateUUID, paginateArray } from '@secureguard/utilities';
import { socketServer } from '../sockets';
import { AuthenticatedRequest } from '../middleware/auth';

export class EventsController {
  public static async getEvents(req: AuthenticatedRequest, res: Response): Promise<void> {
    const params = queryParamsSchema.parse(req.query);
    let items = db.securityEvents.all();

    const { category, severity, actionTaken, protocol } = req.query;
    if (category && category !== 'ALL') items = items.filter(e => e.category === category);
    if (severity && severity !== 'ALL') items = items.filter(e => e.severity === severity);
    if (actionTaken && actionTaken !== 'ALL') items = items.filter(e => e.actionTaken === actionTaken);
    if (protocol && protocol !== 'ALL') items = items.filter(e => e.protocol === protocol);

    if (params.search) {
      const q = params.search.toLowerCase();
      items = items.filter(e =>
        e.eventId.toLowerCase().includes(q) ||
        e.sourceIp.includes(q) ||
        e.destinationIp.includes(q) ||
        e.hostName.toLowerCase().includes(q) ||
        e.message.toLowerCase().includes(q) ||
        e.userName?.toLowerCase().includes(q) ||
        e.processName?.toLowerCase().includes(q)
      );
    }

    // Sort descending by timestamp guarding invalid dates
    items.sort((a, b) => {
      const tb = new Date(b.timestamp).getTime();
      const ta = new Date(a.timestamp).getTime();
      return (Number.isFinite(tb) ? tb : 0) - (Number.isFinite(ta) ? ta : 0);
    });

    const paginated = paginateArray(items, params.page, params.limit);
    res.status(200).json({ success: true, data: paginated, timestamp: new Date().toISOString() });
  }

  public static async getEventById(req: AuthenticatedRequest, res: Response): Promise<void> {
    const item = db.securityEvents.findById(String(req.params.id));
    if (!item) {
      res.status(404).json({ success: false, error: 'Event not found' });
      return;
    }
    res.status(200).json({ success: true, data: item, timestamp: new Date().toISOString() });
  }

  public static async ingestEvent(req: AuthenticatedRequest, res: Response): Promise<void> {
    const body = (req.body && typeof req.body === 'object') ? req.body : {};
    const ALLOWED_SEVERITIES: readonly AlertSeverity[] = [
      AlertSeverity.CRITICAL,
      AlertSeverity.HIGH,
      AlertSeverity.MEDIUM,
      AlertSeverity.LOW,
      AlertSeverity.INFORMATIONAL
    ];
    const ALLOWED_PROTOCOLS = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'SSH', 'DNS', 'OTHER'] as const;
    const ALLOWED_ACTIONS = ['BLOCKED', 'ALLOWED', 'ALERTED', 'DROPPED'] as const;
    type EventProtocol = (typeof ALLOWED_PROTOCOLS)[number];
    type EventAction = (typeof ALLOWED_ACTIONS)[number];

    const rawSeverity = body.severity !== undefined ? String(body.severity) : AlertSeverity.MEDIUM;
    const rawProtocol = body.protocol !== undefined ? String(body.protocol).toUpperCase() : 'TCP';
    const rawAction = body.actionTaken !== undefined ? String(body.actionTaken).toUpperCase() : 'ALLOWED';
    const sourcePort = body.sourcePort !== undefined ? Number(body.sourcePort) : 443;
    const destinationPort = body.destinationPort !== undefined ? Number(body.destinationPort) : 443;

    if (!ALLOWED_SEVERITIES.includes(rawSeverity as AlertSeverity)) {
      res.status(400).json({ success: false, error: 'Invalid event severity' });
      return;
    }
    if (!(ALLOWED_PROTOCOLS as readonly string[]).includes(rawProtocol)) {
      res.status(400).json({ success: false, error: 'Invalid event protocol' });
      return;
    }
    if (!(ALLOWED_ACTIONS as readonly string[]).includes(rawAction)) {
      res.status(400).json({ success: false, error: 'Invalid actionTaken value' });
      return;
    }
    const severity = rawSeverity as AlertSeverity;
    const protocol = rawProtocol as EventProtocol;
    const actionTaken = rawAction as EventAction;
    if (!Number.isInteger(sourcePort) || sourcePort < 0 || sourcePort > 65535 ||
        !Number.isInteger(destinationPort) || destinationPort < 0 || destinationPort > 65535) {
      res.status(400).json({ success: false, error: 'Ports must be integers between 0 and 65535' });
      return;
    }

    const newEvent: ISecurityEvent = {
      id: generateUUID(),
      eventId: `EVT-ING-${crypto.randomInt(100000, 1000000)}`,
      timestamp: new Date().toISOString(),
      category: typeof body.category === 'string' && body.category.trim() ? body.category.trim() : 'Endpoint Detection',
      severity,
      sourceIp: typeof body.sourceIp === 'string' && body.sourceIp.trim() ? body.sourceIp.trim() : '10.0.0.1',
      destinationIp: typeof body.destinationIp === 'string' && body.destinationIp.trim() ? body.destinationIp.trim() : '10.0.0.2',
      sourcePort,
      destinationPort,
      protocol,
      hostName: typeof body.hostName === 'string' && body.hostName.trim() ? body.hostName.trim() : 'edge-sensor-01',
      userName: typeof body.userName === 'string' ? body.userName : undefined,
      processName: typeof body.processName === 'string' ? body.processName : undefined,
      actionTaken,
      message: typeof body.message === 'string' && body.message.trim() ? body.message.trim() : 'Security event ingested',
      rawLog: typeof body.rawLog === 'string' ? body.rawLog : JSON.stringify(body)
    };

    db.securityEvents.create(newEvent);

    socketServer.broadcast({
      type: 'SECURITY_EVENT_INGESTED',
      data: newEvent
    });

    res.status(201).json({ success: true, data: newEvent, message: 'Event ingested' });
  }
}

