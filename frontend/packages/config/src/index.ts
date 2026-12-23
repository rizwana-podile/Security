/**
 * @fileoverview SECUREGUARD Enterprise Configuration & Security Standards
 * Contains RBAC permission matrices, system environment parameters,
 * MITRE ATT&CK catalogs, and CVSS v3.1 scoring constants.
 */

import { UserRole } from '@secureguard/types';

// ============================================================================
// 1. GRANULAR PERMISSION CODES
// ============================================================================

export const PERMISSIONS = {
  // Users & Authentication
  USERS_VIEW: 'users.view',
  USERS_CREATE: 'users.create',
  USERS_UPDATE: 'users.update',
  USERS_DELETE: 'users.delete',
  USERS_MANAGE_ROLES: 'users.manage_roles',
  USERS_LOCK_UNLOCK: 'users.lock_unlock',

  // Incidents
  INCIDENTS_VIEW: 'incidents.view',
  INCIDENTS_CREATE: 'incidents.create',
  INCIDENTS_UPDATE: 'incidents.update',
  INCIDENTS_DELETE: 'incidents.delete',
  INCIDENTS_ASSIGN: 'incidents.assign',
  INCIDENTS_ESCALATE: 'incidents.escalate',
  INCIDENTS_RESOLVE: 'incidents.resolve',
  INCIDENTS_CLOSE: 'incidents.close',

  // Threats
  THREATS_VIEW: 'threats.view',
  THREATS_CREATE: 'threats.create',
  THREATS_UPDATE: 'threats.update',
  THREATS_DELETE: 'threats.delete',
  THREATS_MITIGATE: 'threats.mitigate',

  // Vulnerabilities
  VULNERABILITIES_VIEW: 'vulnerabilities.view',
  VULNERABILITIES_CREATE: 'vulnerabilities.create',
  VULNERABILITIES_UPDATE: 'vulnerabilities.update',
  VULNERABILITIES_DELETE: 'vulnerabilities.delete',
  VULNERABILITIES_PATCH: 'vulnerabilities.patch',
  VULNERABILITIES_ACCEPT_RISK: 'vulnerabilities.accept_risk',

  // Assets
  ASSETS_VIEW: 'assets.view',
  ASSETS_CREATE: 'assets.create',
  ASSETS_UPDATE: 'assets.update',
  ASSETS_DELETE: 'assets.delete',
  ASSETS_SCAN: 'assets.scan',

  // Security Alerts
  ALERTS_VIEW: 'alerts.view',
  ALERTS_CREATE: 'alerts.create',
  ALERTS_ACKNOWLEDGE: 'alerts.acknowledge',
  ALERTS_ESCALATE: 'alerts.escalate',
  ALERTS_RESOLVE: 'alerts.resolve',
  ALERTS_DELETE: 'alerts.delete',

  // SIEM & Security Events
  EVENTS_VIEW: 'events.view',
  EVENTS_SEARCH: 'events.search',
  EVENTS_EXPORT: 'events.export',
  EVENTS_MANAGE_RULES: 'events.manage_rules',

  // Threat Intelligence & IOCs
  INTEL_VIEW: 'intel.view',
  INTEL_CREATE: 'intel.create',
  INTEL_UPDATE: 'intel.update',
  INTEL_DELETE: 'intel.delete',
  INTEL_IMPORT: 'intel.import',

  // Compliance
  COMPLIANCE_VIEW: 'compliance.view',
  COMPLIANCE_UPDATE: 'compliance.update',
  COMPLIANCE_AUDIT: 'compliance.audit',
  COMPLIANCE_UPLOAD_EVIDENCE: 'compliance.upload_evidence',

  // Security Policies
  POLICIES_VIEW: 'policies.view',
  POLICIES_CREATE: 'policies.create',
  POLICIES_UPDATE: 'policies.update',
  POLICIES_DELETE: 'policies.delete',
  POLICIES_APPROVE: 'policies.approve',
  POLICIES_PUBLISH: 'policies.publish',

  // Risk Management
  RISKS_VIEW: 'risks.view',
  RISKS_CREATE: 'risks.create',
  RISKS_UPDATE: 'risks.update',
  RISKS_DELETE: 'risks.delete',
  RISKS_ACCEPT: 'risks.accept',

  // Reports
  REPORTS_VIEW: 'reports.view',
  REPORTS_GENERATE: 'reports.generate',
  REPORTS_EXPORT: 'reports.export',

  // Audit Logs
  AUDIT_VIEW: 'audit.view',
  AUDIT_EXPORT: 'audit.export',

  // System Settings
  SETTINGS_VIEW: 'settings.view',
  SETTINGS_UPDATE: 'settings.update'
} as const;

export type PermissionCode = typeof PERMISSIONS[keyof typeof PERMISSIONS];

export const ALL_PERMISSIONS: PermissionCode[] = Object.values(PERMISSIONS);

// ============================================================================
// 2. ROLE-PERMISSION MATRIX FOR ALL 13 ROLES
// ============================================================================

export const ROLE_PERMISSIONS: Record<UserRole, PermissionCode[]> = {
  [UserRole.SUPER_ADMIN]: ALL_PERMISSIONS,

  [UserRole.SECURITY_ADMIN]: [
    PERMISSIONS.USERS_VIEW, PERMISSIONS.USERS_CREATE, PERMISSIONS.USERS_UPDATE, PERMISSIONS.USERS_LOCK_UNLOCK,
    PERMISSIONS.INCIDENTS_VIEW, PERMISSIONS.INCIDENTS_CREATE, PERMISSIONS.INCIDENTS_UPDATE, PERMISSIONS.INCIDENTS_ASSIGN, PERMISSIONS.INCIDENTS_ESCALATE, PERMISSIONS.INCIDENTS_RESOLVE,
    PERMISSIONS.THREATS_VIEW, PERMISSIONS.THREATS_CREATE, PERMISSIONS.THREATS_UPDATE, PERMISSIONS.THREATS_DELETE, PERMISSIONS.THREATS_MITIGATE,
    PERMISSIONS.VULNERABILITIES_VIEW, PERMISSIONS.VULNERABILITIES_CREATE, PERMISSIONS.VULNERABILITIES_UPDATE, PERMISSIONS.VULNERABILITIES_PATCH,
    PERMISSIONS.ASSETS_VIEW, PERMISSIONS.ASSETS_CREATE, PERMISSIONS.ASSETS_UPDATE, PERMISSIONS.ASSETS_SCAN,
    PERMISSIONS.ALERTS_VIEW, PERMISSIONS.ALERTS_CREATE, PERMISSIONS.ALERTS_ACKNOWLEDGE, PERMISSIONS.ALERTS_ESCALATE, PERMISSIONS.ALERTS_RESOLVE,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH, PERMISSIONS.EVENTS_EXPORT, PERMISSIONS.EVENTS_MANAGE_RULES,
    PERMISSIONS.INTEL_VIEW, PERMISSIONS.INTEL_CREATE, PERMISSIONS.INTEL_UPDATE, PERMISSIONS.INTEL_IMPORT,
    PERMISSIONS.COMPLIANCE_VIEW, PERMISSIONS.COMPLIANCE_UPDATE,
    PERMISSIONS.POLICIES_VIEW, PERMISSIONS.POLICIES_CREATE, PERMISSIONS.POLICIES_UPDATE, PERMISSIONS.POLICIES_APPROVE, PERMISSIONS.POLICIES_PUBLISH,
    PERMISSIONS.RISKS_VIEW, PERMISSIONS.RISKS_CREATE, PERMISSIONS.RISKS_UPDATE,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE, PERMISSIONS.REPORTS_EXPORT,
    PERMISSIONS.AUDIT_VIEW, PERMISSIONS.AUDIT_EXPORT,
    PERMISSIONS.SETTINGS_VIEW, PERMISSIONS.SETTINGS_UPDATE
  ],

  [UserRole.SOC_MANAGER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW, PERMISSIONS.INCIDENTS_CREATE, PERMISSIONS.INCIDENTS_UPDATE, PERMISSIONS.INCIDENTS_DELETE, PERMISSIONS.INCIDENTS_ASSIGN, PERMISSIONS.INCIDENTS_ESCALATE, PERMISSIONS.INCIDENTS_RESOLVE, PERMISSIONS.INCIDENTS_CLOSE,
    PERMISSIONS.THREATS_VIEW, PERMISSIONS.THREATS_CREATE, PERMISSIONS.THREATS_UPDATE, PERMISSIONS.THREATS_MITIGATE,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ASSETS_VIEW, PERMISSIONS.ASSETS_SCAN,
    PERMISSIONS.ALERTS_VIEW, PERMISSIONS.ALERTS_CREATE, PERMISSIONS.ALERTS_ACKNOWLEDGE, PERMISSIONS.ALERTS_ESCALATE, PERMISSIONS.ALERTS_RESOLVE, PERMISSIONS.ALERTS_DELETE,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH, PERMISSIONS.EVENTS_EXPORT, PERMISSIONS.EVENTS_MANAGE_RULES,
    PERMISSIONS.INTEL_VIEW, PERMISSIONS.INTEL_CREATE, PERMISSIONS.INTEL_UPDATE,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE, PERMISSIONS.REPORTS_EXPORT,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.SOC_ANALYST]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW, PERMISSIONS.INCIDENTS_CREATE, PERMISSIONS.INCIDENTS_UPDATE, PERMISSIONS.INCIDENTS_ASSIGN,
    PERMISSIONS.THREATS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.ALERTS_VIEW, PERMISSIONS.ALERTS_CREATE, PERMISSIONS.ALERTS_ACKNOWLEDGE, PERMISSIONS.ALERTS_ESCALATE, PERMISSIONS.ALERTS_RESOLVE,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH,
    PERMISSIONS.INTEL_VIEW,
    PERMISSIONS.REPORTS_VIEW,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.SECURITY_ANALYST]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW, PERMISSIONS.INCIDENTS_CREATE, PERMISSIONS.INCIDENTS_UPDATE,
    PERMISSIONS.THREATS_VIEW, PERMISSIONS.THREATS_CREATE, PERMISSIONS.THREATS_UPDATE,
    PERMISSIONS.VULNERABILITIES_VIEW, PERMISSIONS.VULNERABILITIES_CREATE, PERMISSIONS.VULNERABILITIES_UPDATE,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.ALERTS_VIEW, PERMISSIONS.ALERTS_ACKNOWLEDGE,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH, PERMISSIONS.EVENTS_EXPORT,
    PERMISSIONS.INTEL_VIEW, PERMISSIONS.INTEL_CREATE, PERMISSIONS.INTEL_UPDATE,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.INCIDENT_RESPONDER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW, PERMISSIONS.INCIDENTS_CREATE, PERMISSIONS.INCIDENTS_UPDATE, PERMISSIONS.INCIDENTS_DELETE, PERMISSIONS.INCIDENTS_ASSIGN, PERMISSIONS.INCIDENTS_ESCALATE, PERMISSIONS.INCIDENTS_RESOLVE, PERMISSIONS.INCIDENTS_CLOSE,
    PERMISSIONS.THREATS_VIEW, PERMISSIONS.THREATS_UPDATE,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.ALERTS_VIEW, PERMISSIONS.ALERTS_ACKNOWLEDGE, PERMISSIONS.ALERTS_ESCALATE,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH,
    PERMISSIONS.INTEL_VIEW,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.VULNERABILITY_MANAGER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW, PERMISSIONS.VULNERABILITIES_CREATE, PERMISSIONS.VULNERABILITIES_UPDATE, PERMISSIONS.VULNERABILITIES_DELETE, PERMISSIONS.VULNERABILITIES_PATCH, PERMISSIONS.VULNERABILITIES_ACCEPT_RISK,
    PERMISSIONS.ASSETS_VIEW, PERMISSIONS.ASSETS_SCAN,
    PERMISSIONS.THREATS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE, PERMISSIONS.REPORTS_EXPORT,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.COMPLIANCE_OFFICER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.COMPLIANCE_VIEW, PERMISSIONS.COMPLIANCE_UPDATE, PERMISSIONS.COMPLIANCE_AUDIT, PERMISSIONS.COMPLIANCE_UPLOAD_EVIDENCE,
    PERMISSIONS.POLICIES_VIEW, PERMISSIONS.POLICIES_CREATE, PERMISSIONS.POLICIES_UPDATE, PERMISSIONS.POLICIES_APPROVE, PERMISSIONS.POLICIES_PUBLISH,
    PERMISSIONS.RISKS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE, PERMISSIONS.REPORTS_EXPORT,
    PERMISSIONS.AUDIT_VIEW, PERMISSIONS.AUDIT_EXPORT
  ],

  [UserRole.AUDITOR]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.COMPLIANCE_VIEW,
    PERMISSIONS.POLICIES_VIEW,
    PERMISSIONS.RISKS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.AUDIT_VIEW, PERMISSIONS.AUDIT_EXPORT,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_EXPORT
  ],

  [UserRole.IT_ADMINISTRATOR]: [
    PERMISSIONS.USERS_VIEW, PERMISSIONS.USERS_CREATE, PERMISSIONS.USERS_UPDATE,
    PERMISSIONS.ASSETS_VIEW, PERMISSIONS.ASSETS_CREATE, PERMISSIONS.ASSETS_UPDATE, PERMISSIONS.ASSETS_DELETE, PERMISSIONS.ASSETS_SCAN,
    PERMISSIONS.VULNERABILITIES_VIEW, PERMISSIONS.VULNERABILITIES_PATCH,
    PERMISSIONS.ALERTS_VIEW,
    PERMISSIONS.EVENTS_VIEW,
    PERMISSIONS.POLICIES_VIEW,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.RISK_MANAGER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.RISKS_VIEW, PERMISSIONS.RISKS_CREATE, PERMISSIONS.RISKS_UPDATE, PERMISSIONS.RISKS_DELETE, PERMISSIONS.RISKS_ACCEPT,
    PERMISSIONS.COMPLIANCE_VIEW,
    PERMISSIONS.POLICIES_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.THREATS_VIEW,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE, PERMISSIONS.REPORTS_EXPORT,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.THREAT_INTEL_ANALYST]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INTEL_VIEW, PERMISSIONS.INTEL_CREATE, PERMISSIONS.INTEL_UPDATE, PERMISSIONS.INTEL_DELETE, PERMISSIONS.INTEL_IMPORT,
    PERMISSIONS.THREATS_VIEW, PERMISSIONS.THREATS_CREATE, PERMISSIONS.THREATS_UPDATE,
    PERMISSIONS.INCIDENTS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ALERTS_VIEW,
    PERMISSIONS.EVENTS_VIEW, PERMISSIONS.EVENTS_SEARCH,
    PERMISSIONS.REPORTS_VIEW, PERMISSIONS.REPORTS_GENERATE,
    PERMISSIONS.AUDIT_VIEW
  ],

  [UserRole.VIEWER]: [
    PERMISSIONS.USERS_VIEW,
    PERMISSIONS.INCIDENTS_VIEW,
    PERMISSIONS.THREATS_VIEW,
    PERMISSIONS.VULNERABILITIES_VIEW,
    PERMISSIONS.ASSETS_VIEW,
    PERMISSIONS.ALERTS_VIEW,
    PERMISSIONS.COMPLIANCE_VIEW,
    PERMISSIONS.POLICIES_VIEW,
    PERMISSIONS.RISKS_VIEW,
    PERMISSIONS.REPORTS_VIEW
  ]
};

// ============================================================================
// 3. SAFE RUNTIME ENVIRONMENT ACCESSOR & SYSTEM CONFIGURATION
// ============================================================================

/**
 * Detect runtime execution environment safely without throwing ReferenceError
 */
export const isBrowser: boolean =
  typeof window !== 'undefined' && typeof window.document !== 'undefined';

export const isNode: boolean =
  !isBrowser && typeof process !== 'undefined' && Boolean(process.versions?.node);

/**
 * Safe runtime environment accessor supporting both Node.js and browser runtimes.
 * Does not directly evaluate bare `process.env` so that browser bundles never crash
 * with `ReferenceError: process is not defined`.
 */
const runtimeEnv: Record<string, string | undefined> =
  typeof globalThis !== 'undefined' && 'process' in globalThis
    ? (
        globalThis as typeof globalThis & {
          process?: {
            env?: Record<string, string | undefined>;
          };
        }
      ).process?.env ?? {}
    : {};

/**
 * Helper to safely retrieve environment variables across runtimes
 */
export const getEnv = (key: string, defaultValue: string = ''): string => {
  return runtimeEnv[key] ?? defaultValue;
};

// ----------------------------------------------------------------------------
// 3A. PUBLIC / BROWSER-SAFE CONFIGURATION
// ----------------------------------------------------------------------------
/**
 * Public configuration parameters safe to expose and bundle into browser/client runtimes.
 * Contains no private secrets, tokens, or sensitive database connection strings.
 */
export const PUBLIC_CONFIG = {
  APP_NAME: 'SECUREGUARD Enterprise',
  APP_VERSION: '2.4.0',
  API_PORT: parseInt(runtimeEnv.PORT || '5000', 10),
  WEB_PORT: parseInt(runtimeEnv.WEB_PORT || '8091', 10),
  API_PREFIX: '/api',
  WS_PATH: '/ws',
  CORS_ORIGINS: runtimeEnv.CORS_ORIGIN
    ? runtimeEnv.CORS_ORIGIN.split(',')
    : [
        'http://localhost:8091',
        'http://localhost:5173',
        'http://localhost:3000',
        'http://127.0.0.1:8091',
        'http://127.0.0.1:5173'
      ],
  SECURITY_POLICY: {
    MAX_FAILED_LOGINS: 5,
    LOCKOUT_DURATION_MINUTES: 15,
    SESSION_INACTIVITY_TIMEOUT_MINUTES: 30,
    RATE_LIMIT_WINDOW_MS: 15 * 60 * 1000,
    RATE_LIMIT_MAX_REQUESTS: 1000
  }
} as const;

import crypto from 'crypto';

let ephemeralAccessSecret: string | null = null;
let ephemeralRefreshSecret: string | null = null;

function resolveServerSecret(envKey: 'JWT_SECRET' | 'JWT_REFRESH_SECRET', cacheKind: 'access' | 'refresh'): string {
  if (isBrowser) return '';
  const configured = runtimeEnv[envKey] && String(runtimeEnv[envKey]).trim();
  if (configured) return configured;
  if (runtimeEnv.NODE_ENV === 'production') {
    throw new Error(`${envKey} environment variable must be set in production.`);
  }
  if (cacheKind === 'access') {
    const secret = ephemeralAccessSecret ?? crypto.randomBytes(32).toString('hex');
    ephemeralAccessSecret = secret;
    return secret;
  }
  const secret = ephemeralRefreshSecret ?? crypto.randomBytes(32).toString('hex');
  ephemeralRefreshSecret = secret;
  return secret;
}

// ----------------------------------------------------------------------------
// 3B. SERVER-ONLY CONFIGURATION
// ----------------------------------------------------------------------------
/**
 * Server-only configuration containing sensitive keys, JWT secrets, and database credentials.
 * Secrets are only evaluated in server runtimes and are NEVER exposed to browser bundles.
 */
export const SERVER_CONFIG = {
  ...PUBLIC_CONFIG,
  JWT: {
    get ACCESS_SECRET(): string {
      return resolveServerSecret('JWT_SECRET', 'access');
    },
    get REFRESH_SECRET(): string {
      return resolveServerSecret('JWT_REFRESH_SECRET', 'refresh');
    },
    ACCESS_EXPIRY: '15m',
    REFRESH_EXPIRY: '7d'
  },
  SECURITY: {
    MAX_FAILED_LOGINS: 5,
    LOCKOUT_DURATION_MINUTES: 15,
    PASSWORD_SALT_ROUNDS: 12,
    SESSION_INACTIVITY_TIMEOUT_MINUTES: 30,
    RATE_LIMIT_WINDOW_MS: 15 * 60 * 1000, // 15 minutes
    RATE_LIMIT_MAX_REQUESTS: 1000 // 1000 requests per 15 min
  },
  DATABASE: {
    URI: isBrowser
      ? ''
      : (runtimeEnv.MONGODB_URI || 'mongodb://localhost:27017/secureguard'),
    USE_EMBEDDED_FALLBACK: true
  }
};

/**
 * Backward-compatible SYSTEM_CONFIG.
 * Preserved for existing backend services (apps/api, packages/security, packages/database).
 * Exposes full configuration in Node.js while protecting secrets from browser environments.
 */
export const SYSTEM_CONFIG = SERVER_CONFIG;

// ============================================================================
// 4. MITRE ATT&CK ENTERPRISE TACTICS
// ============================================================================

export const MITRE_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance', description: 'Adversary is trying to gather information they can use to plan future operations.' },
  { id: 'TA0042', name: 'Resource Development', description: 'Adversary is trying to establish resources they can use to support operations.' },
  { id: 'TA0001', name: 'Initial Access', description: 'Adversary is trying to get into your network.' },
  { id: 'TA0002', name: 'Execution', description: 'Adversary is trying to run malicious code.' },
  { id: 'TA0003', name: 'Persistence', description: 'Adversary is trying to maintain their foothold.' },
  { id: 'TA0004', name: 'Privilege Escalation', description: 'Adversary is trying to gain higher-level permissions.' },
  { id: 'TA0005', name: 'Defense Evasion', description: 'Adversary is trying to avoid being detected.' },
  { id: 'TA0006', name: 'Credential Access', description: 'Adversary is trying to steal account names and passwords.' },
  { id: 'TA0007', name: 'Discovery', description: 'Adversary is trying to figure out your environment.' },
  { id: 'TA0008', name: 'Lateral Movement', description: 'Adversary is trying to move through your environment.' },
  { id: 'TA0009', name: 'Collection', description: 'Adversary is trying to gather data of interest to their goal.' },
  { id: 'TA0011', name: 'Command and Control', description: 'Adversary is trying to communicate with compromised systems to control them.' },
  { id: 'TA0010', name: 'Exfiltration', description: 'Adversary is trying to steal data.' },
  { id: 'TA0040', name: 'Impact', description: 'Adversary is trying to manipulate, interrupt, or destroy your systems and data.' }
];

// ============================================================================
// 5. CVSS v3.1 METRIC WEIGHTS & CONSTANTS
// ============================================================================

export const CVSS_V31_CONSTANTS = {
  EXPLOITABILITY_COEFF: 8.22,
  SCOPE_UNCHANGED_COEFF: 6.42,
  SCOPE_CHANGED_COEFF: 7.52,
  
  ATTACK_VECTOR: {
    NETWORK: 0.85,
    ADJACENT: 0.62,
    LOCAL: 0.55,
    PHYSICAL: 0.20
  },
  
  ATTACK_COMPLEXITY: {
    LOW: 0.77,
    HIGH: 0.44
  },
  
  PRIVILEGES_REQUIRED_UNCHANGED: {
    NONE: 0.85,
    LOW: 0.62,
    HIGH: 0.27
  },
  
  PRIVILEGES_REQUIRED_CHANGED: {
    NONE: 0.85,
    LOW: 0.68,
    HIGH: 0.50
  },
  
  USER_INTERACTION: {
    NONE: 0.85,
    REQUIRED: 0.62
  },
  
  IMPACT_METRICS: {
    HIGH: 0.56,
    LOW: 0.22,
    NONE: 0.00
  }
};
