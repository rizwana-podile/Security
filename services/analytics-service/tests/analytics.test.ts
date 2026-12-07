import { describe, it, expect } from 'vitest';
import { FairRiskModel } from '../src/riskQuantification';
import { SocPerformanceCalculator } from '../src/socPerformanceMetrics';

describe('Analytics service FAIR risk & SOC performance calculations', () => {
  it('bounds FAIR PERT sampling, handles zero/negative trials without NaN, and categorizes tiers', () => {
    const model = new FairRiskModel();
    const sample = model.samplePert(10, 999, 20);
    expect(sample).toBeGreaterThanOrEqual(10);
    expect(sample).toBeLessThanOrEqual(20);

    const sim = model.runSimulation({
      threatEventFrequency: { min: 1, mostLikely: 2, max: 4 },
      vulnerability: { min: 0.1, mostLikely: 0.2, max: 0.5 },
      primaryLoss: { min: 10000, mostLikely: 25000, max: 50000 },
      secondaryLossProbability: 0.3,
      secondaryLoss: { min: 5000, mostLikely: 10000, max: 20000 }
    }, 0);

    expect(sim.iterationsCount).toBe(1);
    expect(Number.isFinite(sim.expectedAnnualLoss)).toBe(true);
    expect(model.evaluateRiskTier(1500000)).toBe('Critical');
    expect(model.evaluateRiskTier(250000)).toBe('High');
    expect(model.evaluateRiskTier(50000)).toBe('Medium');
    expect(model.evaluateRiskTier(1000)).toBe('Low');
  });

  it('computes SOC MTTD/MTTA/MTTC/MTTR safely even with string timestamps or invalid dates', () => {
    const calc = new SocPerformanceCalculator();
    const base = new Date('2026-12-07T00:00:00.000Z').getTime();

    const summary = calc.calculateMetrics([
      {
        incidentId: 'inc-1',
        severity: 'Critical',
        occurredAt: new Date(base),
        detectedAt: new Date(base + 15 * 60000),
        acknowledgedAt: new Date(base + 25 * 60000),
        containedAt: new Date(base + 195 * 60000), // 3h after detection -> SLA breach (>2h)
        resolvedAt: new Date(base + 255 * 60000),
        analystId: 'analyst-1'
      },
      {
        incidentId: 'inc-2',
        severity: 'Low',
        occurredAt: 'invalid-date' as any,
        detectedAt: new Date(base),
        acknowledgedAt: new Date(base),
        containedAt: new Date(base),
        resolvedAt: new Date(base),
        analystId: ''
      }
    ]);

    expect(summary.incidentCount).toBe(2);
    expect(summary.criticalIncidentCount).toBe(1);
    expect(summary.slaBreachCount).toBe(1);
    expect(summary.slaComplianceRate).toBe(50);
    expect(summary.analystWorkloadDistribution.Unassigned).toBe(1);
    expect(calc.getSlaStatus(1.0, 'Critical')).toBe('Compliant');
    expect(calc.getSlaStatus(1.8, 'Critical')).toBe('At Risk');
    expect(calc.getSlaStatus(2.5, 'Critical')).toBe('Breached');
  });
});
