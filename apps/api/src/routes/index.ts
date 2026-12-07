/**
 * @fileoverview SECUREGUARD Unified API Route Aggregator
 * Mounts all REST endpoints with authentication and RBAC permissions guards.
 */

import { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { authenticate, requirePermission } from '../middleware/auth';
import { PERMISSIONS } from '@secureguard/config';

import { AuthController } from '../controllers/authController';
import { IncidentsController } from '../controllers/incidentsController';
import { ThreatsController } from '../controllers/threatsController';
import { VulnerabilitiesController } from '../controllers/vulnerabilitiesController';
import { AssetsController } from '../controllers/assetsController';
import { AlertsController } from '../controllers/alertsController';
import { EventsController } from '../controllers/eventsController';
import { IntelController } from '../controllers/intelController';
import { ComplianceController } from '../controllers/complianceController';
import { PoliciesController } from '../controllers/policiesController';
import { RisksController } from '../controllers/risksController';
import { ReportsController } from '../controllers/reportsController';
import { NotificationsController } from '../controllers/notificationsController';
import { UsersController } from '../controllers/usersController';
import { AuditController } from '../controllers/auditController';
import { AnalyticsController } from '../controllers/analyticsController';
import { SearchController } from '../controllers/searchController';

export const apiRouter = Router();

const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: Number(process.env.AUTH_RATE_LIMIT_MAX || 25),
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    error: 'Too many authentication attempts. Please try again later.'
  }
});

// ============================================================================
// 1. AUTHENTICATION & PROFILE
// ============================================================================
const authRouter = Router();
authRouter.post('/login', authRateLimiter, AuthController.login);
authRouter.post('/register', authRateLimiter, AuthController.register);
authRouter.post('/refresh', AuthController.refreshToken);
authRouter.post('/logout', authenticate, AuthController.logout);
authRouter.get('/profile', authenticate, AuthController.getProfile);
authRouter.post('/change-password', authenticate, AuthController.changePassword);
apiRouter.use('/auth', authRouter);

// ============================================================================
// 2. INCIDENTS
// ============================================================================
const incidentsRouter = Router();
incidentsRouter.use(authenticate);
incidentsRouter.get('/', requirePermission(PERMISSIONS.INCIDENTS_VIEW), IncidentsController.getIncidents);
incidentsRouter.get('/:id', requirePermission(PERMISSIONS.INCIDENTS_VIEW), IncidentsController.getIncidentById);
incidentsRouter.post('/', requirePermission(PERMISSIONS.INCIDENTS_CREATE), IncidentsController.createIncident);
incidentsRouter.put('/:id', requirePermission(PERMISSIONS.INCIDENTS_UPDATE), IncidentsController.updateIncident);
incidentsRouter.delete('/:id', requirePermission(PERMISSIONS.INCIDENTS_DELETE), IncidentsController.deleteIncident);
incidentsRouter.post('/:id/comments', requirePermission(PERMISSIONS.INCIDENTS_UPDATE), IncidentsController.addComment);
apiRouter.use('/incidents', incidentsRouter);

// ============================================================================
// 3. THREATS
// ============================================================================
const threatsRouter = Router();
threatsRouter.use(authenticate);
threatsRouter.get('/', requirePermission(PERMISSIONS.THREATS_VIEW), ThreatsController.getThreats);
threatsRouter.get('/:id', requirePermission(PERMISSIONS.THREATS_VIEW), ThreatsController.getThreatById);
threatsRouter.post('/', requirePermission(PERMISSIONS.THREATS_CREATE), ThreatsController.createThreat);
threatsRouter.put('/:id', requirePermission(PERMISSIONS.THREATS_UPDATE), ThreatsController.updateThreat);
threatsRouter.delete('/:id', requirePermission(PERMISSIONS.THREATS_DELETE), ThreatsController.deleteThreat);
apiRouter.use('/threats', threatsRouter);

// ============================================================================
// 4. VULNERABILITIES
// ============================================================================
const vulnsRouter = Router();
vulnsRouter.use(authenticate);
vulnsRouter.get('/', requirePermission(PERMISSIONS.VULNERABILITIES_VIEW), VulnerabilitiesController.getVulnerabilities);
vulnsRouter.get('/:id', requirePermission(PERMISSIONS.VULNERABILITIES_VIEW), VulnerabilitiesController.getVulnerabilityById);
vulnsRouter.post('/calculate-cvss', VulnerabilitiesController.calculateCVSS);
vulnsRouter.post('/', requirePermission(PERMISSIONS.VULNERABILITIES_CREATE), VulnerabilitiesController.createVulnerability);
vulnsRouter.put('/:id', requirePermission(PERMISSIONS.VULNERABILITIES_UPDATE), VulnerabilitiesController.updateVulnerability);
vulnsRouter.delete('/:id', requirePermission(PERMISSIONS.VULNERABILITIES_DELETE), VulnerabilitiesController.deleteVulnerability);
apiRouter.use('/vulnerabilities', vulnsRouter);

// ============================================================================
// 5. ASSETS
// ============================================================================
const assetsRouter = Router();
assetsRouter.use(authenticate);
assetsRouter.get('/', requirePermission(PERMISSIONS.ASSETS_VIEW), AssetsController.getAssets);
assetsRouter.get('/:id', requirePermission(PERMISSIONS.ASSETS_VIEW), AssetsController.getAssetById);
assetsRouter.post('/', requirePermission(PERMISSIONS.ASSETS_CREATE), AssetsController.createAsset);
assetsRouter.put('/:id', requirePermission(PERMISSIONS.ASSETS_UPDATE), AssetsController.updateAsset);
assetsRouter.delete('/:id', requirePermission(PERMISSIONS.ASSETS_DELETE), AssetsController.deleteAsset);
apiRouter.use('/assets', assetsRouter);

// ============================================================================
// 6. ALERTS
// ============================================================================
const alertsRouter = Router();
alertsRouter.use(authenticate);
alertsRouter.get('/', requirePermission(PERMISSIONS.ALERTS_VIEW), AlertsController.getAlerts);
alertsRouter.get('/:id', requirePermission(PERMISSIONS.ALERTS_VIEW), AlertsController.getAlertById);
alertsRouter.post('/', requirePermission(PERMISSIONS.ALERTS_CREATE), AlertsController.createAlert);
alertsRouter.post('/:id/acknowledge', requirePermission(PERMISSIONS.ALERTS_ACKNOWLEDGE), AlertsController.acknowledgeAlert);
alertsRouter.post('/:id/escalate', requirePermission(PERMISSIONS.ALERTS_ESCALATE), AlertsController.escalateAlert);
alertsRouter.post('/:id/resolve', requirePermission(PERMISSIONS.ALERTS_RESOLVE), AlertsController.resolveAlert);
alertsRouter.delete('/:id', requirePermission(PERMISSIONS.ALERTS_DELETE), AlertsController.deleteAlert);
apiRouter.use('/alerts', alertsRouter);

// ============================================================================
// 7. SIEM & SECURITY EVENTS
// ============================================================================
const eventsRouter = Router();
eventsRouter.use(authenticate);
eventsRouter.get('/', requirePermission(PERMISSIONS.EVENTS_VIEW), EventsController.getEvents);
eventsRouter.get('/:id', requirePermission(PERMISSIONS.EVENTS_VIEW), EventsController.getEventById);
eventsRouter.post('/ingest', EventsController.ingestEvent);
apiRouter.use('/events', eventsRouter);

// ============================================================================
// 8. THREAT INTELLIGENCE
// ============================================================================
const intelRouter = Router();
intelRouter.use(authenticate);
intelRouter.get('/indicators', requirePermission(PERMISSIONS.INTEL_VIEW), IntelController.getIndicators);
intelRouter.get('/indicators/:id', requirePermission(PERMISSIONS.INTEL_VIEW), IntelController.getIndicatorById);
intelRouter.post('/indicators', requirePermission(PERMISSIONS.INTEL_CREATE), IntelController.createIndicator);
intelRouter.put('/indicators/:id', requirePermission(PERMISSIONS.INTEL_UPDATE), IntelController.updateIndicator);
intelRouter.delete('/indicators/:id', requirePermission(PERMISSIONS.INTEL_DELETE), IntelController.deleteIndicator);
intelRouter.get('/actors', requirePermission(PERMISSIONS.INTEL_VIEW), IntelController.getThreatActors);
apiRouter.use('/threat-intelligence', intelRouter);

// ============================================================================
// 9. COMPLIANCE
// ============================================================================
const complianceRouter = Router();
complianceRouter.use(authenticate);
complianceRouter.get('/controls', requirePermission(PERMISSIONS.COMPLIANCE_VIEW), ComplianceController.getControls);
complianceRouter.get('/controls/:id', requirePermission(PERMISSIONS.COMPLIANCE_VIEW), ComplianceController.getControlById);
complianceRouter.put('/controls/:id', requirePermission(PERMISSIONS.COMPLIANCE_UPDATE), ComplianceController.updateControl);
complianceRouter.post('/controls/:id/evidence', requirePermission(PERMISSIONS.COMPLIANCE_UPLOAD_EVIDENCE), ComplianceController.uploadEvidence);
apiRouter.use('/compliance', complianceRouter);

// ============================================================================
// 10. POLICIES
// ============================================================================
const policiesRouter = Router();
policiesRouter.use(authenticate);
policiesRouter.get('/', requirePermission(PERMISSIONS.POLICIES_VIEW), PoliciesController.getPolicies);
policiesRouter.get('/:id', requirePermission(PERMISSIONS.POLICIES_VIEW), PoliciesController.getPolicyById);
policiesRouter.post('/', requirePermission(PERMISSIONS.POLICIES_CREATE), PoliciesController.createPolicy);
policiesRouter.put('/:id', requirePermission(PERMISSIONS.POLICIES_UPDATE), PoliciesController.updatePolicy);
policiesRouter.delete('/:id', requirePermission(PERMISSIONS.POLICIES_DELETE), PoliciesController.deletePolicy);
apiRouter.use('/policies', policiesRouter);

// ============================================================================
// 11. RISK MANAGEMENT
// ============================================================================
const risksRouter = Router();
risksRouter.use(authenticate);
risksRouter.get('/', requirePermission(PERMISSIONS.RISKS_VIEW), RisksController.getRisks);
risksRouter.get('/:id', requirePermission(PERMISSIONS.RISKS_VIEW), RisksController.getRiskById);
risksRouter.post('/', requirePermission(PERMISSIONS.RISKS_CREATE), RisksController.createRisk);
risksRouter.put('/:id', requirePermission(PERMISSIONS.RISKS_UPDATE), RisksController.updateRisk);
risksRouter.delete('/:id', requirePermission(PERMISSIONS.RISKS_DELETE), RisksController.deleteRisk);
apiRouter.use('/risks', risksRouter);

// ============================================================================
// 12. REPORTS
// ============================================================================
const reportsRouter = Router();
reportsRouter.use(authenticate);
reportsRouter.get('/', requirePermission(PERMISSIONS.REPORTS_VIEW), ReportsController.getReports);
reportsRouter.get('/:id', requirePermission(PERMISSIONS.REPORTS_VIEW), ReportsController.getReportById);
reportsRouter.get('/:id/download', requirePermission(PERMISSIONS.REPORTS_EXPORT), ReportsController.downloadReport);
reportsRouter.post('/generate', requirePermission(PERMISSIONS.REPORTS_GENERATE), ReportsController.generateReport);
reportsRouter.delete('/:id', requirePermission(PERMISSIONS.REPORTS_GENERATE), ReportsController.deleteReport);
apiRouter.use('/reports', reportsRouter);

// ============================================================================
// 13. NOTIFICATIONS
// ============================================================================
const notifsRouter = Router();
notifsRouter.use(authenticate);
notifsRouter.get('/', NotificationsController.getNotifications);
notifsRouter.get('/unread-count', NotificationsController.getUnreadCount);
notifsRouter.post('/mark-all-read', NotificationsController.markAllAsRead);
notifsRouter.post('/:id/read', NotificationsController.markAsRead);
notifsRouter.delete('/:id', NotificationsController.deleteNotification);
apiRouter.use('/notifications', notifsRouter);

// ============================================================================
// 14. USERS & ROLES
// ============================================================================
const usersRouter = Router();
usersRouter.use(authenticate);
usersRouter.get('/', requirePermission(PERMISSIONS.USERS_VIEW), UsersController.getUsers);
usersRouter.get('/:id', requirePermission(PERMISSIONS.USERS_VIEW), UsersController.getUserById);
usersRouter.post('/', requirePermission(PERMISSIONS.USERS_CREATE), UsersController.createUser);
usersRouter.put('/:id', requirePermission(PERMISSIONS.USERS_UPDATE), UsersController.updateUser);
usersRouter.delete('/:id', requirePermission(PERMISSIONS.USERS_DELETE), UsersController.deleteUser);
usersRouter.post('/:id/toggle-lock', requirePermission(PERMISSIONS.USERS_LOCK_UNLOCK), UsersController.toggleLock);
apiRouter.use('/users', usersRouter);

// ============================================================================
// 15. AUDIT TRAIL
// ============================================================================
const auditRouter = Router();
auditRouter.use(authenticate);
auditRouter.get('/', requirePermission(PERMISSIONS.AUDIT_VIEW), AuditController.getLogs);
auditRouter.get('/:id', requirePermission(PERMISSIONS.AUDIT_VIEW), AuditController.getLogById);
apiRouter.use('/audit', auditRouter);

// ============================================================================
// 16. DASHBOARD ANALYTICS SUITE (ALL 8 DASHBOARDS)
// ============================================================================
const analyticsRouter = Router();
analyticsRouter.use(authenticate);
analyticsRouter.get('/executive', AnalyticsController.getExecutiveMetrics);
analyticsRouter.get('/soc', AnalyticsController.getSOCMetrics);
analyticsRouter.get('/incident-response', AnalyticsController.getIncidentMetrics);
analyticsRouter.get('/vulnerabilities', AnalyticsController.getVulnerabilityMetrics);
analyticsRouter.get('/threat-intelligence', AnalyticsController.getThreatIntelMetrics);
analyticsRouter.get('/compliance', AnalyticsController.getComplianceMetrics);
analyticsRouter.get('/risk', AnalyticsController.getRiskMetrics);
analyticsRouter.get('/assets', AnalyticsController.getAssetMetrics);
apiRouter.use('/analytics', analyticsRouter);

// ============================================================================
// 17. GLOBAL SEARCH
// ============================================================================
apiRouter.get('/search', authenticate, SearchController.search);

// ============================================================================
// 18. SYSTEM HEALTH CHECK
// ============================================================================
apiRouter.get('/health', (req, res) => {
  res.status(200).json({
    status: 'HEALTHY',
    service: 'SECUREGUARD Enterprise API',
    version: '2.4.0',
    timestamp: new Date().toISOString()
  });
});
