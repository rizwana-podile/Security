/**
 * @fileoverview SECUREGUARD Enterprise Database Layer
 * Provides Mongoose schemas, indexes, and an automatic embedded fallback
 * data store for guaranteed zero-downtime execution and rapid testing.
 */

import fs from 'fs';
import path from 'path';
import mongoose, { Schema } from 'mongoose';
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
  RiskLevel,
  RiskStatus,
  AuditAction,
  NotificationPriority,
  NotificationCategory,
  ReportType,
  ReportFormat
} from '@secureguard/types';
import { SYSTEM_CONFIG } from '@secureguard/config';
import { createLogger } from '@secureguard/logger';
import { generateUUID } from '@secureguard/utilities';

const logger = createLogger('Database');

// ============================================================================
// 1. MONGOOSE SCHEMAS & DEFINITIONS
// ============================================================================

export const UserSchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  email: { type: String, required: true, unique: true, lowercase: true, trim: true, index: true },
  passwordHash: { type: String, required: true },
  firstName: { type: String, required: true },
  lastName: { type: String, required: true },
  role: { type: String, enum: Object.values(UserRole), default: UserRole.VIEWER, index: true },
  department: { type: String, required: true },
  title: { type: String, required: true },
  status: { type: String, enum: Object.values(UserStatus), default: UserStatus.ACTIVE, index: true },
  avatarUrl: { type: String },
  phone: { type: String },
  twoFactorEnabled: { type: Boolean, default: false },
  twoFactorSecret: { type: String },
  failedLoginAttempts: { type: Number, default: 0 },
  lockoutUntil: { type: Date, default: null },
  lastLoginAt: { type: Date, default: null },
  lastLoginIp: { type: String, default: null },
  passwordChangedAt: { type: Date, default: Date.now }
}, { timestamps: true });

export const IncidentSchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  incidentNumber: { type: String, required: true, unique: true, index: true },
  title: { type: String, required: true, index: true },
  description: { type: String, required: true },
  category: { type: String, enum: Object.values(IncidentCategory), required: true, index: true },
  severity: { type: String, enum: Object.values(IncidentSeverity), required: true, index: true },
  priority: { type: String, enum: Object.values(IncidentPriority), required: true, index: true },
  status: { type: String, enum: Object.values(IncidentStatus), default: IncidentStatus.NEW, index: true },
  affectedAssetId: { type: String, index: true },
  affectedAssetName: { type: String },
  affectedUserId: { type: String },
  affectedUserName: { type: String },
  source: { type: String, default: 'Manual SOC' },
  assignedAnalystId: { type: String, index: true },
  assignedAnalystName: { type: String },
  reportedById: { type: String, required: true },
  reportedByName: { type: String, required: true },
  detectionTime: { type: Date, default: Date.now },
  containmentTime: { type: Date, default: null },
  resolutionTime: { type: Date, default: null },
  impactAssessment: { type: String, required: true },
  rootCauseAnalysis: { type: String },
  resolutionSummary: { type: String },
  notes: { type: String, default: '' },
  tags: [{ type: String }],
  timeline: [{
    id: { type: String, default: generateUUID },
    timestamp: { type: Date, default: Date.now },
    author: { type: String, required: true },
    action: { type: String, required: true },
    description: { type: String, required: true },
    metadata: { type: Schema.Types.Mixed }
  }],
  comments: [{
    id: { type: String, default: generateUUID },
    authorId: { type: String, required: true },
    authorName: { type: String, required: true },
    authorRole: { type: String, required: true },
    authorAvatar: { type: String },
    comment: { type: String, required: true },
    createdAt: { type: Date, default: Date.now }
  }],
  evidence: [{
    id: { type: String, default: generateUUID },
    fileName: { type: String, required: true },
    fileSize: { type: Number, required: true },
    fileType: { type: String, required: true },
    fileHashSha256: { type: String, required: true },
    uploadedBy: { type: String, required: true },
    uploadedAt: { type: Date, default: Date.now },
    description: { type: String }
  }]
}, { timestamps: true });

export const ThreatSchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  threatCode: { type: String, required: true, unique: true, index: true },
  name: { type: String, required: true, index: true },
  type: { type: String, enum: Object.values(ThreatType), required: true, index: true },
  severity: { type: String, enum: Object.values(ThreatSeverity), required: true, index: true },
  status: { type: String, enum: Object.values(ThreatStatus), default: ThreatStatus.ACTIVE, index: true },
  threatScore: { type: Number, min: 0, max: 100, default: 50 },
  confidenceScore: { type: Number, min: 0, max: 100, default: 80 },
  originCountry: { type: String },
  threatActor: { type: String },
  description: { type: String, required: true },
  mitreTactics: [{ type: String }],
  mitreTechniques: [{ type: String }],
  affectedAssetsCount: { type: Number, default: 0 },
  indicatorsOfCompromise: [{ type: String }],
  mitigationStrategy: { type: String, required: true },
  assignedToId: { type: String },
  assignedToName: { type: String },
  firstDetectedAt: { type: Date, default: Date.now },
  lastObservedAt: { type: Date, default: Date.now }
}, { timestamps: true });

export const VulnerabilitySchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  cveId: { type: String, required: true, index: true },
  cweId: { type: String },
  title: { type: String, required: true, index: true },
  description: { type: String, required: true },
  cvssScore: { type: Number, min: 0.0, max: 10.0, required: true, index: true },
  cvssDetails: {
    vectorString: { type: String, required: true },
    baseScore: { type: Number, required: true },
    attackVector: { type: String, required: true },
    attackComplexity: { type: String, required: true },
    privilegesRequired: { type: String, required: true },
    userInteraction: { type: String, required: true },
    scope: { type: String, required: true },
    confidentialityImpact: { type: String, required: true },
    integrityImpact: { type: String, required: true },
    availabilityImpact: { type: String, required: true }
  },
  severity: { type: String, enum: Object.values(VulnerabilitySeverity), required: true, index: true },
  status: { type: String, enum: Object.values(VulnerabilityStatus), default: VulnerabilityStatus.OPEN, index: true },
  affectedAssetId: { type: String, required: true, index: true },
  affectedAssetName: { type: String, required: true },
  affectedAssetIp: { type: String },
  detectedDate: { type: Date, default: Date.now },
  dueDate: { type: Date, required: true, index: true },
  assignedPersonId: { type: String },
  assignedPersonName: { type: String },
  remediationSteps: { type: String, required: true },
  patchVersion: { type: String },
  exploitAvailable: { type: Boolean, default: false },
  epssScore: { type: Number, min: 0, max: 1 },
  riskAcceptanceReason: { type: String },
  closedAt: { type: Date, default: null }
}, { timestamps: true });

export const AssetSchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  assetTag: { type: String, required: true, unique: true, index: true },
  name: { type: String, required: true, index: true },
  type: { type: String, enum: Object.values(AssetType), required: true, index: true },
  operatingSystem: { type: String, required: true },
  osVersion: { type: String },
  ipAddress: { type: String, required: true, index: true },
  macAddress: { type: String, required: true },
  location: { type: String, required: true },
  ownerDepartment: { type: String, required: true, index: true },
  ownerId: { type: String },
  ownerName: { type: String },
  criticality: { type: String, enum: Object.values(AssetCriticality), required: true, index: true },
  status: { type: String, enum: Object.values(AssetStatus), default: AssetStatus.ONLINE, index: true },
  securityScore: { type: Number, min: 0, max: 100, default: 85 },
  openVulnerabilitiesCount: { type: Number, default: 0 },
  activeIncidentsCount: { type: Number, default: 0 },
  installedSoftware: [{ type: String }],
  lastScanDate: { type: Date, default: Date.now },
  isProtected: { type: Boolean, default: true },
  edrAgentVersion: { type: String }
}, { timestamps: true });

export const AlertSchema = new Schema({
  id: { type: String, default: generateUUID, unique: true, index: true },
  alertNumber: { type: String, required: true, unique: true, index: true },
  title: { type: String, required: true, index: true },
  description: { type: String, required: true },
  severity: { type: String, enum: Object.values(AlertSeverity), required: true, index: true },
  status: { type: String, enum: Object.values(AlertStatus), default: AlertStatus.NEW, index: true },
  source: { type: String, required: true, index: true },
  sourceIp: { type: String },
  destinationIp: { type: String },
  destinationPort: { type: Number },
  associatedAssetId: { type: String },
  associatedAssetName: { type: String },
  mitreTactic: { type: String },
  mitreTechnique: { type: String },
  escalatedToIncidentId: { type: String },
  assignedAnalystId: { type: String },
  assignedAnalystName: { type: String },
  acknowledgedAt: { type: Date, default: null },
  resolvedAt: { type: Date, default: null },
  timestamp: { type: Date, default: Date.now, index: true },
  rawPayload: { type: Schema.Types.Mixed }
}, { timestamps: true });

// ============================================================================
// 2. RESILIENT EMBEDDED DATA STORE (ZERO-DEPENDENCY ENGINE)
// ============================================================================

export class CollectionStore<T extends { id: string; [key: string]: any }> {
  private items: Map<string, T> = new Map();
  public name: string;

  constructor(name: string) {
    this.name = name;
  }

  public countDocuments(query: Record<string, any> = {}): number {
    return this.find(query).length;
  }

  public find(query: Record<string, any> = {}): T[] {
    let result = Array.from(this.items.values());

    for (const [key, val] of Object.entries(query)) {
      if (val === undefined) continue;

      if (key === '$or' && Array.isArray(val)) {
        result = result.filter(item => {
          return val.some(subQuery => {
            return Object.entries(subQuery).every(([subK, subV]) => {
              if (subV instanceof RegExp) {
                return subV.test(String(item[subK] || ''));
              }
              return item[subK] === subV;
            });
          });
        });
        continue;
      }

      if (val instanceof RegExp) {
        result = result.filter(item => val.test(String(item[key] || '')));
      } else if (typeof val === 'object' && val !== null) {
        if ('$in' in val && Array.isArray(val.$in)) {
          result = result.filter(item => val.$in.includes(item[key]));
        } else if ('$gte' in val || '$lte' in val) {
          result = result.filter(item => {
            const itemVal = item[key];
            if (val.$gte !== undefined && itemVal < val.$gte) return false;
            if (val.$lte !== undefined && itemVal > val.$lte) return false;
            return true;
          });
        } else {
          result = result.filter(item => item[key] === val);
        }
      } else {
        result = result.filter(item => item[key] === val);
      }
    }

    return result;
  }

  public findOne(query: Record<string, any> = {}): T | null {
    const list = this.find(query);
    return list.length > 0 ? list[0] : null;
  }

  public findById(id: string): T | null {
    return this.items.get(id) || null;
  }

  public create(data: Partial<T>): T {
    const id = data.id || generateUUID();
    const now = new Date().toISOString();
    const doc = {
      ...data,
      id,
      createdAt: (data as any).createdAt || now,
      updatedAt: now
    } as unknown as T;
    this.items.set(id, doc);
    return doc;
  }

  public insertMany(docs: Partial<T>[]): T[] {
    return docs.map(d => this.create(d));
  }

  public findByIdAndUpdate(id: string, updates: Partial<T>, options: { new?: boolean } = {}): T | null {
    const existing = this.items.get(id);
    if (!existing) return null;

    const updated = {
      ...existing,
      ...updates,
      id: existing.id,
      updatedAt: new Date().toISOString()
    } as unknown as T;
    this.items.set(id, updated);
    return updated;
  }

  public findByIdAndDelete(id: string): T | null {
    const existing = this.items.get(id);
    if (!existing) return null;
    this.items.delete(id);
    return existing;
  }

  public clear(): void {
    this.items.clear();
  }

  public all(): T[] {
    return Array.from(this.items.values());
  }
}

// Global In-Memory Database Registry
export class InMemoryDatabase {
  public users = new CollectionStore<any>('users');
  public roles = new CollectionStore<any>('roles');
  public sessions = new CollectionStore<any>('sessions');
  public loginHistory = new CollectionStore<any>('loginHistory');
  public incidents = new CollectionStore<any>('incidents');
  public threats = new CollectionStore<any>('threats');
  public vulnerabilities = new CollectionStore<any>('vulnerabilities');
  public assets = new CollectionStore<any>('assets');
  public alerts = new CollectionStore<any>('alerts');
  public securityEvents = new CollectionStore<any>('securityEvents');
  public auditLogs = new CollectionStore<any>('auditLogs');
  public complianceControls = new CollectionStore<any>('complianceControls');
  public policies = new CollectionStore<any>('policies');
  public risks = new CollectionStore<any>('risks');
  public threatIndicators = new CollectionStore<any>('threatIndicators');
  public threatActors = new CollectionStore<any>('threatActors');
  public notifications = new CollectionStore<any>('notifications');
  public reports = new CollectionStore<any>('reports');
  public systemSettings = new CollectionStore<any>('systemSettings');

  private storageFile = path.resolve(process.cwd(), 'data', 'db-store.json');

  private getResolvedStorageFile(): string {
    if (fs.existsSync(this.storageFile)) return this.storageFile;
    const candidates = [
      path.resolve(__dirname, '..', '..', '..', 'data', 'db-store.json'),
      path.resolve(__dirname, '..', '..', 'data', 'db-store.json'),
      path.resolve(process.cwd(), '..', '..', 'data', 'db-store.json'),
      path.resolve(process.cwd(), '..', 'data', 'db-store.json')
    ];
    for (const cand of candidates) {
      if (fs.existsSync(cand)) {
        this.storageFile = cand;
        return cand;
      }
    }
    return this.storageFile;
  }

  public saveToDisk(): void {
    try {
      const filePath = this.getResolvedStorageFile();
      const dataDir = path.dirname(filePath);
      if (!fs.existsSync(dataDir)) {
        fs.mkdirSync(dataDir, { recursive: true });
      }
      const state: Record<string, any[]> = {};
      const keys = Object.keys(this) as (keyof InMemoryDatabase)[];
      for (const k of keys) {
        if (this[k] instanceof CollectionStore) {
          state[k] = (this[k] as CollectionStore<any>).all();
        }
      }
      const tmpPath = `${filePath}.tmp`;
      fs.writeFileSync(tmpPath, JSON.stringify(state), 'utf-8');
      fs.renameSync(tmpPath, filePath);
    } catch (err) {
      logger.warn('Could not save embedded database to disk (continuing in-memory): ' + err);
    }
  }

  public loadFromDisk(): boolean {
    try {
      const filePath = this.getResolvedStorageFile();
      if (!fs.existsSync(filePath)) return false;
      const content = fs.readFileSync(filePath, 'utf-8');
      const state = JSON.parse(content);
      for (const [key, items] of Object.entries(state)) {
        if ((this as any)[key] instanceof CollectionStore && Array.isArray(items)) {
          (this as any)[key].clear();
          (this as any)[key].insertMany(items);
        }
      }
      logger.info(`Loaded embedded database from disk (${this.users.countDocuments()} users, ${this.incidents.countDocuments()} incidents)`);
      return true;
    } catch (err) {
      logger.warn('Failed to parse database store from disk: ' + err);
      return false;
    }
  }
}

export const db = new InMemoryDatabase();

// ============================================================================
// 3. DATABASE INITIALIZATION & HEALTH CHECK
// ============================================================================

export async function initDatabase(): Promise<{ isConnected: boolean; mode: 'mongodb' | 'embedded' }> {
  try {
    if (SYSTEM_CONFIG.DATABASE.URI && process.env.USE_MONGO === 'true') {
      logger.info(`Attempting MongoDB connection to ${SYSTEM_CONFIG.DATABASE.URI}...`);
      await mongoose.connect(SYSTEM_CONFIG.DATABASE.URI, {
        serverSelectionTimeoutMS: 3000
      });
      logger.info('Connected successfully to MongoDB cluster');
      return { isConnected: true, mode: 'mongodb' };
    }
  } catch (err: any) {
    logger.warn(`MongoDB unavailable (${err.message}). Using high-performance embedded persistence store.`);
  }

  // Load from disk if available
  db.loadFromDisk();
  logger.info('Initialized SecureGuard Embedded Database Engine (ready for full CRUD)');
  return { isConnected: true, mode: 'embedded' };
}
