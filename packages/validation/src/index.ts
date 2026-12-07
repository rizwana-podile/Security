/**
 * @fileoverview SECUREGUARD Data Validation & Schema Enforcement
 * Defines comprehensive Zod schemas for all API payloads, entity updates,
 * authentication requests, and query parameters.
 */

import { z } from 'zod';
import {
  UserRole,
  UserStatus,
  IncidentSeverity,
  IncidentPriority,
  IncidentStatus,
  IncidentCategory,
  ThreatType,
  ThreatSeverity,
  ThreatStatus,
  VulnerabilitySeverity,
  VulnerabilityStatus,
  AssetType,
  AssetCriticality,
  AssetStatus,
  AlertSeverity,
  AlertStatus,
  EventCategory,
  IOCType,
  ComplianceStandard,
  ControlStatus,
  PolicyStatus,
  PolicyCategory,
  RiskStatus,
  ReportType,
  ReportFormat
} from '@secureguard/types';

// ============================================================================
// 1. AUTHENTICATION & PROFILE SCHEMAS
// ============================================================================

export const loginSchema = z.object({
  email: z.string().email('Valid enterprise email is required'),
  password: z.string().min(8, 'Password must be at least 8 characters'),
  twoFactorCode: z.string().length(6, '2FA code must be 6 digits').optional()
});

export const registerSchema = z.object({
  email: z.string().email('Valid corporate email is required'),
  password: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .regex(/[A-Z]/, 'Password must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Password must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Password must contain at least one digit')
    .regex(/[^A-Za-z0-9]/, 'Password must contain at least one special character'),
  firstName: z.string().min(2, 'First name must be at least 2 characters'),
  lastName: z.string().min(2, 'Last name must be at least 2 characters'),
  role: z.nativeEnum(UserRole).default(UserRole.VIEWER),
  department: z.string().min(2, 'Department is required'),
  title: z.string().min(2, 'Job title is required'),
  phone: z.string().optional()
});

export const forgotPasswordSchema = z.object({
  email: z.string().email('Valid corporate email is required')
});

export const resetPasswordSchema = z.object({
  token: z.string().min(1, 'Reset token is required'),
  newPassword: z
    .string()
    .min(10, 'Password must be at least 10 characters')
    .regex(/[A-Z]/, 'Must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Must contain at least one digit')
    .regex(/[^A-Za-z0-9]/, 'Must contain at least one special character')
});

export const changePasswordSchema = z.object({
  currentPassword: z.string().min(1, 'Current password is required'),
  newPassword: z
    .string()
    .min(10, 'New password must be at least 10 characters')
    .regex(/[A-Z]/, 'Must contain at least one uppercase letter')
    .regex(/[a-z]/, 'Must contain at least one lowercase letter')
    .regex(/[0-9]/, 'Must contain at least one digit')
    .regex(/[^A-Za-z0-9]/, 'Must contain at least one special character')
});

export const twoFactorVerifySchema = z.object({
  code: z.string().length(6, 'Verification code must be 6 digits')
});

// ============================================================================
// 2. INCIDENT SCHEMAS
// ============================================================================

export const createIncidentSchema = z.object({
  title: z.string().min(5, 'Incident title must be at least 5 characters'),
  description: z.string().min(10, 'Detailed incident description is required'),
  category: z.nativeEnum(IncidentCategory),
  severity: z.nativeEnum(IncidentSeverity),
  priority: z.nativeEnum(IncidentPriority),
  status: z.nativeEnum(IncidentStatus).default(IncidentStatus.NEW),
  affectedAssetId: z.string().optional(),
  affectedAssetName: z.string().optional(),
  affectedUserId: z.string().optional(),
  affectedUserName: z.string().optional(),
  source: z.string().default('Manual SOC Triage'),
  assignedAnalystId: z.string().optional(),
  assignedAnalystName: z.string().optional(),
  impactAssessment: z.string().min(5, 'Impact assessment is required'),
  notes: z.string().default(''),
  tags: z.array(z.string()).default([])
});

export const updateIncidentSchema = createIncidentSchema.partial().extend({
  containmentTime: z.string().optional().nullable(),
  resolutionTime: z.string().optional().nullable(),
  rootCauseAnalysis: z.string().optional(),
  resolutionSummary: z.string().optional()
});

export const incidentCommentSchema = z.object({
  comment: z.string().min(2, 'Comment cannot be empty')
});

// ============================================================================
// 3. THREAT SCHEMAS
// ============================================================================

export const createThreatSchema = z.object({
  name: z.string().min(3, 'Threat name is required'),
  type: z.nativeEnum(ThreatType),
  severity: z.nativeEnum(ThreatSeverity),
  status: z.nativeEnum(ThreatStatus).default(ThreatStatus.ACTIVE),
  threatScore: z.number().min(0).max(100).default(50),
  confidenceScore: z.number().min(0).max(100).default(80),
  originCountry: z.string().optional(),
  threatActor: z.string().optional(),
  description: z.string().min(10, 'Threat description is required'),
  mitreTactics: z.array(z.string()).default([]),
  mitreTechniques: z.array(z.string()).default([]),
  affectedAssetsCount: z.number().min(0).default(0),
  indicatorsOfCompromise: z.array(z.string()).default([]),
  mitigationStrategy: z.string().min(5, 'Mitigation strategy is required'),
  assignedToId: z.string().optional(),
  assignedToName: z.string().optional()
});

export const updateThreatSchema = createThreatSchema.partial();

// ============================================================================
// 4. VULNERABILITY SCHEMAS
// ============================================================================

export const createVulnerabilitySchema = z.object({
  cveId: z.string().regex(/^CVE-\d{4}-\d{4,7}$/, 'Valid CVE format (CVE-YYYY-NNNN) required'),
  cweId: z.string().optional(),
  title: z.string().min(5, 'Title is required'),
  description: z.string().min(10, 'Description is required'),
  cvssScore: z.number().min(0.0).max(10.0),
  cvssDetails: z.object({
    vectorString: z.string(),
    baseScore: z.number(),
    attackVector: z.enum(['NETWORK', 'ADJACENT', 'LOCAL', 'PHYSICAL']),
    attackComplexity: z.enum(['LOW', 'HIGH']),
    privilegesRequired: z.enum(['NONE', 'LOW', 'HIGH']),
    userInteraction: z.enum(['NONE', 'REQUIRED']),
    scope: z.enum(['UNCHANGED', 'CHANGED']),
    confidentialityImpact: z.enum(['NONE', 'LOW', 'HIGH']),
    integrityImpact: z.enum(['NONE', 'LOW', 'HIGH']),
    availabilityImpact: z.enum(['NONE', 'LOW', 'HIGH'])
  }),
  severity: z.nativeEnum(VulnerabilitySeverity),
  status: z.nativeEnum(VulnerabilityStatus).default(VulnerabilityStatus.OPEN),
  affectedAssetId: z.string().min(1, 'Affected asset is required'),
  affectedAssetName: z.string().min(1, 'Affected asset name is required'),
  affectedAssetIp: z.string().optional(),
  dueDate: z.string().min(1, 'Due date is required'),
  assignedPersonId: z.string().optional(),
  assignedPersonName: z.string().optional(),
  remediationSteps: z.string().min(10, 'Remediation steps are required'),
  patchVersion: z.string().optional(),
  exploitAvailable: z.boolean().default(false),
  epssScore: z.number().min(0).max(1).optional()
});

export const updateVulnerabilitySchema = createVulnerabilitySchema.partial().extend({
  riskAcceptanceReason: z.string().optional(),
  closedAt: z.string().optional().nullable()
});

// ============================================================================
// 5. ASSET SCHEMAS
// ============================================================================

export const createAssetSchema = z.object({
  name: z.string().min(3, 'Asset hostname or name is required'),
  type: z.nativeEnum(AssetType),
  operatingSystem: z.string().min(2, 'Operating system is required'),
  osVersion: z.string().optional(),
  ipAddress: z.string().min(7, 'Valid IP address required'),
  macAddress: z.string().regex(/^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/, 'Valid MAC address format required'),
  location: z.string().min(2, 'Physical or cloud location required'),
  ownerDepartment: z.string().min(2, 'Owner department required'),
  ownerId: z.string().optional(),
  ownerName: z.string().optional(),
  criticality: z.nativeEnum(AssetCriticality),
  status: z.nativeEnum(AssetStatus).default(AssetStatus.ONLINE),
  securityScore: z.number().min(0).max(100).default(85),
  isProtected: z.boolean().default(true),
  edrAgentVersion: z.string().optional()
});

export const updateAssetSchema = createAssetSchema.partial();

// ============================================================================
// 6. ALERT & SIEM SCHEMAS
// ============================================================================

export const createAlertSchema = z.object({
  title: z.string().min(5, 'Alert title is required'),
  description: z.string().min(10, 'Alert description is required'),
  severity: z.nativeEnum(AlertSeverity),
  status: z.nativeEnum(AlertStatus).default(AlertStatus.NEW),
  source: z.string().min(2, 'Alert source is required'),
  sourceIp: z.string().optional(),
  destinationIp: z.string().optional(),
  destinationPort: z.number().optional(),
  associatedAssetId: z.string().optional(),
  associatedAssetName: z.string().optional(),
  mitreTactic: z.string().optional(),
  mitreTechnique: z.string().optional(),
  rawPayload: z.record(z.any()).optional()
});

export const updateAlertSchema = createAlertSchema.partial().extend({
  escalatedToIncidentId: z.string().optional(),
  assignedAnalystId: z.string().optional(),
  assignedAnalystName: z.string().optional(),
  acknowledgedAt: z.string().optional().nullable(),
  resolvedAt: z.string().optional().nullable()
});

// ============================================================================
// 7. THREAT INTELLIGENCE (IOC) SCHEMAS
// ============================================================================

export const createIOCSchema = z.object({
  value: z.string().min(3, 'Indicator value is required'),
  type: z.nativeEnum(IOCType),
  threatType: z.nativeEnum(ThreatType),
  threatScore: z.number().min(0).max(100).default(60),
  confidenceScore: z.number().min(0).max(100).default(80),
  threatActor: z.string().optional(),
  malwareFamily: z.string().optional(),
  source: z.string().default('Internal Intelligence'),
  description: z.string().min(5, 'Description is required'),
  isActive: z.boolean().default(true),
  mitreTechniques: z.array(z.string()).default([]),
  tags: z.array(z.string()).default([])
});

export const updateIOCSchema = createIOCSchema.partial();

// ============================================================================
// 8. RISK MANAGEMENT SCHEMAS
// ============================================================================

export const createRiskSchema = z.object({
  title: z.string().min(5, 'Risk title is required'),
  category: z.string().min(2, 'Risk category is required'),
  description: z.string().min(10, 'Risk description is required'),
  likelihood: z.number().min(1).max(5),
  impact: z.number().min(1).max(5),
  riskOwnerId: z.string().min(1, 'Risk owner ID is required'),
  riskOwnerName: z.string().min(1, 'Risk owner name is required'),
  status: z.nativeEnum(RiskStatus).default(RiskStatus.IDENTIFIED),
  mitigationStrategy: z.string().min(10, 'Mitigation strategy is required'),
  mitigationProgress: z.number().min(0).max(100).default(0),
  targetDate: z.string().min(1, 'Target remediation date is required'),
  reviewFrequencyMonths: z.number().min(1).max(24).default(6),
  affectedAssets: z.array(z.string()).default([])
});

export const updateRiskSchema = createRiskSchema.partial().extend({
  acceptanceJustification: z.string().optional()
});

// ============================================================================
// 9. SECURITY POLICY SCHEMAS
// ============================================================================

export const createPolicySchema = z.object({
  title: z.string().min(5, 'Policy title is required'),
  category: z.nativeEnum(PolicyCategory),
  version: z.string().regex(/^\d+\.\d+(\.\d+)?$/, 'Version format (X.Y or X.Y.Z) required'),
  status: z.nativeEnum(PolicyStatus).default(PolicyStatus.DRAFT),
  ownerId: z.string().min(1, 'Owner ID is required'),
  ownerName: z.string().min(1, 'Owner name is required'),
  scope: z.string().min(5, 'Policy scope is required'),
  content: z.string().min(20, 'Policy document content is required'),
  effectiveDate: z.string().min(1, 'Effective date is required'),
  reviewDate: z.string().min(1, 'Review date is required')
});

export const updatePolicySchema = createPolicySchema.partial().extend({
  approverId: z.string().optional(),
  approverName: z.string().optional(),
  approvedAt: z.string().optional().nullable()
});

// ============================================================================
// 10. COMPLIANCE CONTROL SCHEMAS
// ============================================================================

export const updateControlSchema = z.object({
  status: z.nativeEnum(ControlStatus),
  complianceScore: z.number().min(0).max(100),
  remediationPlan: z.string().optional(),
  ownerId: z.string().optional(),
  ownerName: z.string().optional()
});

// ============================================================================
// 11. REPORT GENERATION SCHEMAS
// ============================================================================

export const generateReportSchema = z.object({
  title: z.string().min(3, 'Report title is required'),
  type: z.nativeEnum(ReportType),
  format: z.nativeEnum(ReportFormat).default(ReportFormat.PDF),
  dateRangeStart: z.string().min(1, 'Start date is required'),
  dateRangeEnd: z.string().min(1, 'End date is required')
});

// ============================================================================
// 12. QUERY PARAMS SCHEMA
// ============================================================================

export const queryParamsSchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().optional(),
  sortBy: z.string().optional(),
  sortOrder: z.enum(['asc', 'desc']).default('desc'),
  startDate: z.string().optional(),
  endDate: z.string().optional()
});
