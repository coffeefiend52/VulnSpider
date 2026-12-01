import type { CodeFinding, SeverityLevel } from '../types';

export type SeverityCounts = Record<SeverityLevel, number>;

/** How many findings have at least one vulnerability of each severity. */
export function severityCounts(findings: CodeFinding[]): SeverityCounts {
  const counts: SeverityCounts = { critical: 0, high: 0, info: 0, low: 0, medium: 0 };
  for (const finding of findings) {
    for (const severity of new Set(finding.vulnerabilities.map((v) => v.severity))) {
      counts[severity]++;
    }
  }
  return counts;
}
