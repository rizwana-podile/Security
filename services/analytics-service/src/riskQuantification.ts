/**
 * @fileoverview FAIR (Factor Analysis of Information Risk) Quantitative Model Engine
 * Standard mathematical implementation for computing annualized loss expectancy (ALE)
 * and probabilistic cyber risk distributions.
 */

export interface FairRiskParameters {
  threatEventFrequency: { min: number; mostLikely: number; max: number };
  vulnerability: { min: number; mostLikely: number; max: number }; // 0 to 1
  primaryLoss: { min: number; mostLikely: number; max: number }; // USD
  secondaryLossProbability: number; // 0 to 1
  secondaryLoss: { min: number; mostLikely: number; max: number }; // USD
}

export interface FairSimulationResult {
  lossEventFrequency: number;
  expectedAnnualLoss: number;
  loss10thPercentile: number;
  loss50thPercentile: number;
  loss90thPercentile: number;
  loss99thPercentile: number;
  iterationsCount: number;
}

export class FairRiskModel {
  /**
   * Sample from a Beta-PERT distribution given min, mode, and max
   */
  public samplePert(min: number, mode: number, max: number): number {
    if (!Number.isFinite(min) || !Number.isFinite(max)) return 0;
    if (min >= max) return min;
    const safeMode = Number.isFinite(mode) ? Math.min(max, Math.max(min, mode)) : (min + max) / 2;
    const mu = (min + 4 * safeMode + max) / 6;
    const sigma = (max - min) / 6;

    // Approximate beta random variable using Box-Muller transformation
    const u1 = Math.max(0.0001, Math.random());
    const u2 = Math.random();
    const z = Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
    const sample = mu + z * sigma;
    return Math.min(max, Math.max(min, sample));
  }

  /**
   * Execute Monte Carlo trials
   */
  public runSimulation(params: FairRiskParameters, trials: number = 10000): FairSimulationResult {
    const safeTrials = Number.isFinite(trials) && trials >= 1 ? Math.floor(trials) : 1;
    const secProb = Math.min(1, Math.max(0, params.secondaryLossProbability || 0));
    const annualLosses: number[] = [];

    for (let i = 0; i < safeTrials; i++) {
      const tef = this.samplePert(params.threatEventFrequency.min, params.threatEventFrequency.mostLikely, params.threatEventFrequency.max);
      const vuln = this.samplePert(params.vulnerability.min, params.vulnerability.mostLikely, params.vulnerability.max);
      const lef = tef * vuln;

      // Primary loss
      const pLoss = this.samplePert(params.primaryLoss.min, params.primaryLoss.mostLikely, params.primaryLoss.max);
      
      // Secondary loss
      let sLoss = 0;
      if (Math.random() < secProb) {
        sLoss = this.samplePert(params.secondaryLoss.min, params.secondaryLoss.mostLikely, params.secondaryLoss.max);
      }

      const totalLossPerEvent = pLoss + sLoss;
      const annualLoss = lef * totalLossPerEvent;
      annualLosses.push(annualLoss);
    }

    annualLosses.sort((a, b) => a - b);

    const getPercentile = (p: number) => {
      const idx = Math.min(annualLosses.length - 1, Math.floor((p / 100) * annualLosses.length));
      return annualLosses[idx];
    };

    const sum = annualLosses.reduce((acc, v) => acc + v, 0);
    const mean = sum / annualLosses.length;

    const tefAvg = (params.threatEventFrequency.min + 4 * params.threatEventFrequency.mostLikely + params.threatEventFrequency.max) / 6;
    const vulnAvg = (params.vulnerability.min + 4 * params.vulnerability.mostLikely + params.vulnerability.max) / 6;

    return {
      lossEventFrequency: Number((tefAvg * vulnAvg).toFixed(2)),
      expectedAnnualLoss: Math.round(mean),
      loss10thPercentile: Math.round(getPercentile(10)),
      loss50thPercentile: Math.round(getPercentile(50)),
      loss90thPercentile: Math.round(getPercentile(90)),
      loss99thPercentile: Math.round(getPercentile(99)),
      iterationsCount: safeTrials
    };
  }

  /**
   * Risk categorization matrix
   */
  public evaluateRiskTier(annualLoss: number): 'Low' | 'Medium' | 'High' | 'Critical' {
    if (annualLoss >= 1000000) return 'Critical';
    if (annualLoss >= 250000) return 'High';
    if (annualLoss >= 50000) return 'Medium';
    return 'Low';
  }
}

export const fairRiskModel = new FairRiskModel();
