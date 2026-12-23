/**
 * @fileoverview SECUREGUARD Analytics & Dashboards Controller
 * Dispatches calculated real-time telemetry metrics for all 8 enterprise dashboards.
 */

import { Response } from 'express';
import { AnalyticsService } from '@secureguard/analytics-service';
import { AuthenticatedRequest } from '../middleware/auth';

export class AnalyticsController {
  private static sendSuccess(res: Response, data: unknown): void {
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getExecutiveMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getExecutiveDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getSOCMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getSOCDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getIncidentMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getIncidentDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getVulnerabilityMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getVulnerabilityDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getThreatIntelMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getThreatIntelDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getComplianceMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getComplianceDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getRiskMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getRiskDashboard();
    AnalyticsController.sendSuccess(res, data);
  }

  public static async getAssetMetrics(req: AuthenticatedRequest, res: Response): Promise<void> {
    const data = AnalyticsService.getAssetDashboard();
    AnalyticsController.sendSuccess(res, data);
  }
}
