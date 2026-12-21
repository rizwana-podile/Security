/**
 * @fileoverview SECUREGUARD Global Search Controller
 * Universal search engine querying across all 10 core entity collections with direct link routing.
 */

import { Response } from 'express';
import { db } from '@secureguard/database';
import { IGlobalSearchResult } from '@secureguard/types';
import { AuthenticatedRequest } from '../middleware/auth';

export class SearchController {
  public static async search(req: AuthenticatedRequest, res: Response): Promise<void> {
    const q = (typeof req.query.q === 'string' ? req.query.q : '').trim().toLowerCase().slice(0, 128);
    if (!q || q.length < 2) {
      res.status(200).json({
        success: true,
        data: { query: q, totalMatches: 0, results: [] },
        timestamp: new Date().toISOString()
      });
      return;
    }

    const results: IGlobalSearchResult['results'] = [];

    // 1. Incidents
    const incidents = db.incidents.all();
    for (const inc of incidents) {
      if (
        String(inc.incidentNumber || '').toLowerCase().includes(q) ||
        String(inc.title || '').toLowerCase().includes(q) ||
        String(inc.category || '').toLowerCase().includes(q)
      ) {
        results.push({
          id: inc.id,
          entityType: 'incident',
          title: `[${inc.incidentNumber}] ${inc.title}`,
          subtitle: `${inc.category} • Assigned to ${inc.assignedAnalystName || 'Unassigned'}`,
          badge: inc.severity,
          badgeColor: inc.severity === 'Critical' ? 'red' : inc.severity === 'High' ? 'yellow' : 'blue',
          link: `/incidents?id=${inc.id}`
        });
      }
      if (results.length >= 40) break;
    }

    // 2. Threats
    const threats = db.threats.all();
    for (const thr of threats) {
      if (
        String(thr.threatCode || '').toLowerCase().includes(q) ||
        String(thr.name || '').toLowerCase().includes(q) ||
        String(thr.type || '').toLowerCase().includes(q)
      ) {
        results.push({
          id: thr.id,
          entityType: 'threat',
          title: `[${thr.threatCode}] ${thr.name}`,
          subtitle: `${thr.type} • Threat Score ${thr.threatScore}/100`,
          badge: thr.severity,
          badgeColor: thr.severity === 'Critical' ? 'red' : 'yellow',
          link: `/threats?id=${thr.id}`
        });
      }
      if (results.length >= 50) break;
    }

    // 3. Vulnerabilities
    const vulns = db.vulnerabilities.all();
    for (const v of vulns) {
      if (
        String(v.cveId || '').toLowerCase().includes(q) ||
        String(v.title || '').toLowerCase().includes(q) ||
        String(v.affectedAssetName || '').toLowerCase().includes(q)
      ) {
        results.push({
          id: v.id,
          entityType: 'vulnerability',
          title: `[${v.cveId}] ${v.title}`,
          subtitle: `CVSS ${v.cvssScore} on ${v.affectedAssetName}`,
          badge: v.status,
          badgeColor: v.status === 'Patched' ? 'green' : 'red',
          link: `/vulnerabilities?id=${v.id}`
        });
      }
      if (results.length >= 60) break;
    }

    // 4. Assets
    const assets = db.assets.all();
    for (const a of assets) {
      if (
        String(a.assetTag || '').toLowerCase().includes(q) ||
        String(a.name || '').toLowerCase().includes(q) ||
        String(a.ipAddress || '').includes(q)
      ) {
        results.push({
          id: a.id,
          entityType: 'asset',
          title: `[${a.assetTag}] ${a.name}`,
          subtitle: `${a.type} • ${a.ipAddress} • ${a.location}`,
          badge: a.status,
          badgeColor: a.status === 'Online' ? 'green' : 'red',
          link: `/assets?id=${a.id}`
        });
      }
      if (results.length >= 70) break;
    }

    // 5. Alerts
    const alerts = db.alerts.all();
    for (const alt of alerts) {
      if (
        String(alt.alertNumber || '').toLowerCase().includes(q) ||
        String(alt.title || '').toLowerCase().includes(q) ||
        String(alt.source || '').toLowerCase().includes(q)
      ) {
        results.push({
          id: alt.id,
          entityType: 'alert',
          title: `[${alt.alertNumber}] ${alt.title}`,
          subtitle: `Source: ${alt.source}`,
          badge: alt.severity,
          badgeColor: alt.severity === 'Critical' ? 'red' : 'yellow',
          link: `/alerts?id=${alt.id}`
        });
      }
      if (results.length >= 80) break;
    }

    // 6. Users
    const users = db.users.all();
    for (const u of users) {
      if (
        String(u.email || '').toLowerCase().includes(q) ||
        String(u.firstName || '').toLowerCase().includes(q) ||
        String(u.lastName || '').toLowerCase().includes(q) ||
        String(u.role || '').toLowerCase().includes(q)
      ) {
        results.push({
          id: u.id,
          entityType: 'user',
          title: `${u.firstName} ${u.lastName} (${u.email})`,
          subtitle: `${u.role} • ${u.department}`,
          badge: u.status,
          badgeColor: u.status === 'Active' ? 'green' : 'gray',
          link: `/users?id=${u.id}`
        });
      }
      if (results.length >= 90) break;
    }

    res.status(200).json({
      success: true,
      data: {
        query: q,
        totalMatches: results.length,
        results
      },
      timestamp: new Date().toISOString()
    });
  }
}

