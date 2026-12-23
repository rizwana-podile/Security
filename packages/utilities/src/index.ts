/**
 * @fileoverview SECUREGUARD Core Utilities & Algorithms
 * Implements standard CVSS v3.1 calculation, 5x5 enterprise risk matrix,
 * cryptographic hashing, CSV/JSON data exporting, and query formatting.
 */

import crypto from 'crypto';
import { 
  VulnerabilitySeverity, 
  RiskLevel, 
  type ICVSSv3Score, 
  type IPaginatedResult 
} from '@secureguard/types';
import { CVSS_V31_CONSTANTS } from '@secureguard/config';

// ============================================================================
// 1. CVSS v3.1 SCORING ENGINE
// ============================================================================

export interface CVSSv31Input {
  attackVector: 'NETWORK' | 'ADJACENT' | 'LOCAL' | 'PHYSICAL';
  attackComplexity: 'LOW' | 'HIGH';
  privilegesRequired: 'NONE' | 'LOW' | 'HIGH';
  userInteraction: 'NONE' | 'REQUIRED';
  scope: 'UNCHANGED' | 'CHANGED';
  confidentialityImpact: 'NONE' | 'LOW' | 'HIGH';
  integrityImpact: 'NONE' | 'LOW' | 'HIGH';
  availabilityImpact: 'NONE' | 'LOW' | 'HIGH';
}

/**
 * Calculates official FIRST CVSS v3.1 Base Score, Severity, and Vector String
 */
export function calculateCVSSv31(input: CVSSv31Input): ICVSSv3Score {
  const {
    attackVector,
    attackComplexity,
    privilegesRequired,
    userInteraction,
    scope,
    confidentialityImpact,
    integrityImpact,
    availabilityImpact
  } = input;

  // 1. Exploitability Metrics
  const av = CVSS_V31_CONSTANTS.ATTACK_VECTOR[attackVector];
  const ac = CVSS_V31_CONSTANTS.ATTACK_COMPLEXITY[attackComplexity];
  const pr = scope === 'UNCHANGED' 
    ? CVSS_V31_CONSTANTS.PRIVILEGES_REQUIRED_UNCHANGED[privilegesRequired]
    : CVSS_V31_CONSTANTS.PRIVILEGES_REQUIRED_CHANGED[privilegesRequired];
  const ui = CVSS_V31_CONSTANTS.USER_INTERACTION[userInteraction];

  const c = CVSS_V31_CONSTANTS.IMPACT_METRICS[confidentialityImpact];
  const i = CVSS_V31_CONSTANTS.IMPACT_METRICS[integrityImpact];
  const a = CVSS_V31_CONSTANTS.IMPACT_METRICS[availabilityImpact];

  if (
    av === undefined || ac === undefined || pr === undefined || ui === undefined ||
    c === undefined || i === undefined || a === undefined ||
    (scope !== 'UNCHANGED' && scope !== 'CHANGED')
  ) {
    throw new Error('Invalid CVSS v3.1 metric value provided');
  }

  const exploitability = CVSS_V31_CONSTANTS.EXPLOITABILITY_COEFF * av * ac * pr * ui;

  // 2. Impact Sub Score (ISS)
  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));

  let impact = 0;
  if (scope === 'UNCHANGED') {
    impact = CVSS_V31_CONSTANTS.SCOPE_UNCHANGED_COEFF * iss;
  } else {
    impact = CVSS_V31_CONSTANTS.SCOPE_CHANGED_COEFF * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }

  // 3. Base Score Calculation
  let baseScore = 0;
  if (impact <= 0) {
    baseScore = 0;
  } else if (scope === 'UNCHANGED') {
    baseScore = Math.min(impact + exploitability, 10);
    baseScore = Math.ceil(baseScore * 10) / 10;
  } else {
    baseScore = Math.min(1.08 * (impact + exploitability), 10);
    baseScore = Math.ceil(baseScore * 10) / 10;
  }

  // Ensure 1 decimal precision
  baseScore = parseFloat(baseScore.toFixed(1));

  // 4. Construct Vector String
  const avCode = attackVector === 'NETWORK' ? 'N' : attackVector === 'ADJACENT' ? 'A' : attackVector === 'LOCAL' ? 'L' : 'P';
  const acCode = attackComplexity === 'LOW' ? 'L' : 'H';
  const prCode = privilegesRequired === 'NONE' ? 'N' : privilegesRequired === 'LOW' ? 'L' : 'H';
  const uiCode = userInteraction === 'NONE' ? 'N' : 'R';
  const sCode = scope === 'UNCHANGED' ? 'U' : 'C';
  const cCode = confidentialityImpact === 'HIGH' ? 'H' : confidentialityImpact === 'LOW' ? 'L' : 'N';
  const iCode = integrityImpact === 'HIGH' ? 'H' : integrityImpact === 'LOW' ? 'L' : 'N';
  const aCode = availabilityImpact === 'HIGH' ? 'H' : availabilityImpact === 'LOW' ? 'L' : 'N';

  const vectorString = `CVSS:3.1/AV:${avCode}/AC:${acCode}/PR:${prCode}/UI:${uiCode}/S:${sCode}/C:${cCode}/I:${iCode}/A:${aCode}`;

  return {
    vectorString,
    baseScore,
    attackVector,
    attackComplexity,
    privilegesRequired,
    userInteraction,
    scope,
    confidentialityImpact,
    integrityImpact,
    availabilityImpact
  };
}

/**
 * Maps numeric CVSS Base Score to VulnerabilitySeverity Enum
 */
export function getCVSSSeverity(score: number): VulnerabilitySeverity {
  if (!Number.isFinite(score) || score < 0) return VulnerabilitySeverity.NONE;
  if (score >= 9.0) return VulnerabilitySeverity.CRITICAL;
  if (score >= 7.0) return VulnerabilitySeverity.HIGH;
  if (score >= 4.0) return VulnerabilitySeverity.MEDIUM;
  if (score >= 0.1) return VulnerabilitySeverity.LOW;
  return VulnerabilitySeverity.NONE;
}

// ============================================================================
// 2. 5x5 ENTERPRISE RISK MATRIX ENGINE
// ============================================================================

export interface RiskEvaluationResult {
  inherentScore: number;
  residualScore: number;
  riskLevel: RiskLevel;
  matrixCoordinates: { likelihood: number; impact: number };
}

/**
 * Evaluates 5x5 Risk Heatmap: Likelihood (1-5) x Impact (1-5)
 * and calculates residual risk factoring in mitigation percentage.
 */
export function evaluateRisk(
  likelihood: number,
  impact: number,
  mitigationProgress: number = 0 // 0 to 100%
): RiskEvaluationResult {
  const safeLikelihood = Math.max(1, Math.min(5, Math.round(likelihood)));
  const safeImpact = Math.max(1, Math.min(5, Math.round(impact)));
  
  const inherentScore = safeLikelihood * safeImpact; // 1 to 25

  // Mitigation reduction factor (up to 70% reduction at 100% progress)
  const reductionFactor = (Math.max(0, Math.min(100, mitigationProgress)) / 100) * 0.7;
  const residualScore = Math.max(1, parseFloat((inherentScore * (1 - reductionFactor)).toFixed(1)));

  let riskLevel: RiskLevel;
  if (residualScore >= 18) {
    riskLevel = RiskLevel.CRITICAL;
  } else if (residualScore >= 12) {
    riskLevel = RiskLevel.HIGH;
  } else if (residualScore >= 6) {
    riskLevel = RiskLevel.MEDIUM;
  } else if (residualScore >= 3) {
    riskLevel = RiskLevel.LOW;
  } else {
    riskLevel = RiskLevel.VERY_LOW;
  }

  return {
    inherentScore,
    residualScore,
    riskLevel,
    matrixCoordinates: {
      likelihood: safeLikelihood,
      impact: safeImpact
    }
  };
}

// ============================================================================
// 3. CRYPTOGRAPHIC & IDENTIFIER UTILITIES
// ============================================================================

export function generateUUID(): string {
  return crypto.randomUUID();
}

export function generateIncidentNumber(seq: number): string {
  const year = new Date().getFullYear();
  return `INC-${year}-${seq.toString().padStart(4, '0')}`;
}

export function generateThreatCode(seq: number): string {
  return `THR-${seq.toString().padStart(4, '0')}`;
}

export function generateAlertNumber(seq: number): string {
  return `ALT-${seq.toString().padStart(4, '0')}`;
}

export function generateAssetTag(type: string, seq: number): string {
  const prefix = type.substring(0, 3).toUpperCase();
  return `AST-${prefix}-${seq.toString().padStart(4, '0')}`;
}

export function hashStringSHA256(content: string): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

// ============================================================================
// 4. DATA EXPORT GENERATORS (CSV & JSON)
// ============================================================================

/**
 * Formats an array of objects into RFC 4180 compliant CSV string
 */
export function exportToCSV<T extends Record<string, any>>(data: T[], columns: { key: keyof T; header: string }[]): string {
  if (!data || data.length === 0) {
    return columns.map(c => `"${c.header}"`).join(',') + '\r\n';
  }

  const headerRow = columns.map(c => `"${c.header.replace(/"/g, '""')}"`).join(',');
  const dataRows = data.map(item => {
    return columns.map(c => {
      const val = item[c.key];
      if (val === null || val === undefined) {
        return '""';
      }
      const rawStr = typeof val === 'object' ? JSON.stringify(val) : String(val);
      const safeStr = /^[=+\-@\t\r]/.test(rawStr) ? `'${rawStr}` : rawStr;
      return `"${safeStr.replace(/"/g, '""')}"`;
    }).join(',');
  });

  return [headerRow, ...dataRows].join('\r\n');
}

/**
 * Formats an array of objects into structured, indented JSON
 */
export function exportToJSON<T>(data: T): string {
  return JSON.stringify(data, null, 2);
}

// ============================================================================
// 5. PAGINATION & FILTER UTILITIES
// ============================================================================

export function paginateArray<T>(
  items: T[],
  page: number = 1,
  limit: number = 20
): IPaginatedResult<T> {
  const safePage = Math.max(1, page);
  const safeLimit = Math.max(1, limit);
  const totalItems = items.length;
  const totalPages = Math.ceil(totalItems / safeLimit) || 1;
  const startIndex = (safePage - 1) * safeLimit;
  const paginatedItems = items.slice(startIndex, startIndex + safeLimit);

  return {
    items: paginatedItems,
    pagination: {
      page: safePage,
      limit: safeLimit,
      totalItems,
      totalPages,
      hasNextPage: safePage < totalPages,
      hasPrevPage: safePage > 1
    }
  };
}

export function formatDurationHoursMinutes(minutes: number): string {
  if (!minutes || minutes <= 0) return '0m';
  const hrs = Math.floor(minutes / 60);
  const mins = Math.round(minutes % 60);
  if (hrs === 0) return `${mins}m`;
  if (mins === 0) return `${hrs}h`;
  return `${hrs}h ${mins}m`;
}
