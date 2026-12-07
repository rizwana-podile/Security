/**
 * @fileoverview Threat Intelligence IOC (Indicator of Compromise) Enrichment Engine
 * Computes Shannon entropy, DGA probability, IP subnetting, and threat risk scoring.
 */

export interface IocEnrichmentData {
  value: string;
  type: 'IP' | 'DOMAIN' | 'URL' | 'HASH_SHA256' | 'HASH_MD5';
  reputationScore: number; // 0 to 100
  threatClassification: 'Benign' | 'Suspicious' | 'Malicious';
  shannonEntropy?: number;
  isLikelyDga?: boolean;
  autonomousSystem?: { asn: number; org: string; country: string };
  confidence: number;
}

export class IocEnrichmentEngine {
  /**
   * Calculate Shannon Entropy of a string to detect algorithmic domain generation (DGA)
   */
  public calculateEntropy(input: string): number {
    if (!input || input.length === 0) return 0;
    const freq: Record<string, number> = {};
    for (const char of input) {
      freq[char] = (freq[char] || 0) + 1;
    }

    let entropy = 0;
    const len = input.length;
    for (const char in freq) {
      const p = freq[char] / len;
      entropy -= p * Math.log2(p);
    }
    return Number(entropy.toFixed(3));
  }

  private isValidIpv4(value: string): boolean {
    const parts = value.split('.');
    if (parts.length !== 4) return false;
    return parts.every(part => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
  }

  private isInternalIpv4(ip: string): boolean {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 10 ||
      a === 127 ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 169 && b === 254)
    );
  }

  private extractDomainLabel(hostOrDomain: string): string {
    const parts = hostOrDomain.toLowerCase().split('.').filter(Boolean);
    return parts.length > 1 ? parts[parts.length - 2] : (parts[0] || hostOrDomain);
  }

  public classifyIocType(ioc: string): 'IP' | 'DOMAIN' | 'URL' | 'HASH_SHA256' | 'HASH_MD5' {
    const trimmed = (ioc || '').trim();
    if (/^[a-fA-F0-9]{64}$/.test(trimmed)) return 'HASH_SHA256';
    if (/^[a-fA-F0-9]{32}$/.test(trimmed)) return 'HASH_MD5';
    if (/^https?:\/\//i.test(trimmed)) return 'URL';
    if (this.isValidIpv4(trimmed)) return 'IP';
    return 'DOMAIN';
  }

  public enrich(ioc: string): IocEnrichmentData {
    const trimmed = (ioc || '').trim();
    const type = this.classifyIocType(trimmed);
    let entropy = 0;
    let isDga = false;
    let score = 20;

    if (type === 'DOMAIN' || type === 'URL') {
      let host = trimmed;
      if (type === 'URL') {
        try {
          host = new URL(trimmed).hostname;
        } catch {
          host = trimmed;
        }
      }
      const mainDomain = this.extractDomainLabel(host);
      entropy = this.calculateEntropy(mainDomain);
      if (entropy > 3.8 && mainDomain.length > 12) {
        isDga = true;
        score = 85;
      }
    } else if (type === 'IP') {
      score = this.isInternalIpv4(trimmed) ? 5 : 65;
    } else if (type === 'HASH_SHA256' || type === 'HASH_MD5') {
      score = 75;
    }

    let classification: 'Benign' | 'Suspicious' | 'Malicious' = 'Benign';
    if (score >= 75) classification = 'Malicious';
    else if (score >= 40) classification = 'Suspicious';

    return {
      value: trimmed,
      type,
      reputationScore: score,
      threatClassification: classification,
      shannonEntropy: entropy > 0 ? entropy : undefined,
      isLikelyDga: isDga,
      confidence: 90
    };
  }
}

export const iocEnrichmentEngine = new IocEnrichmentEngine();
