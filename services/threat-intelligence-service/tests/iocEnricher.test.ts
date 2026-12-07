import { describe, it, expect } from 'vitest';
import { IocEnrichmentEngine } from '../src/iocEnricher';

describe('IocEnrichmentEngine classification, RFC1918 detection, and DGA scoring', () => {
  const engine = new IocEnrichmentEngine();

  it('rejects out-of-range IPv4 octets and recognizes full RFC 1918 / loopback / link-local ranges', () => {
    expect(engine.classifyIocType('999.999.999.999')).toBe('DOMAIN');
    expect(engine.classifyIocType(' 8.8.8.8 ')).toBe('IP');

    expect(engine.enrich('172.24.10.5').threatClassification).toBe('Benign');
    expect(engine.enrich('127.0.0.1').threatClassification).toBe('Benign');
    expect(engine.enrich('169.254.10.1').threatClassification).toBe('Benign');
    expect(engine.enrich('45.33.32.156').threatClassification).toBe('Suspicious');
  });

  it('extracts URL hostnames for DGA Shannon entropy evaluation and trims IOC values', () => {
    const dgaUrl = engine.enrich('  https://qx8zk2v9m4p7n1w5.com/beacon  ');
    expect(dgaUrl.type).toBe('URL');
    expect(dgaUrl.value).toBe('https://qx8zk2v9m4p7n1w5.com/beacon');
    expect(dgaUrl.isLikelyDga).toBe(true);
    expect(dgaUrl.threatClassification).toBe('Malicious');

    const benignDomain = engine.enrich('example.com');
    expect(benignDomain.isLikelyDga).toBe(false);
    expect(benignDomain.threatClassification).toBe('Benign');
  });
});
