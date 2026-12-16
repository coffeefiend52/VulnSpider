import type { ChecklistItem, CodeFinding, SeverityLevel, Site } from '../types';

/** Most to least severe. */
export const SEVERITY_ORDER: readonly SeverityLevel[] = [
  'critical',
  'high',
  'medium',
  'low',
  'info',
];

/**
 * Mantine colours for each severity, used for every severity badge and
 * accent. Orange and blue mean a severity and nothing else.
 */
export const SEVERITY_COLORS: Record<SeverityLevel, string> = {
  critical: 'red',
  high: 'orange',
  info: 'gray',
  low: 'blue',
  medium: 'yellow',
};

/**
 * Mantine colours for anything that isn't a severity: a check's result, a
 * scan's state. Kept to these four so a colour reads the same everywhere.
 */
export const STATUS_COLORS = {
  /** Broken or failed: an expired certificate, a failed scan. */
  failed: 'red',
  /** Facts and states that are neither good nor bad. */
  neutral: 'gray',
  /** Checked and fine. */
  ok: 'forest',
  /** Worth a look, or only partly done. */
  warning: 'yellow',
} as const;

/** How each severity is written wherever it's shown. */
export const SEVERITY_LABELS: Record<SeverityLevel, string> = {
  critical: 'Critical',
  high: 'High',
  info: 'Info',
  low: 'Low',
  medium: 'Medium',
};

export function severityRank(severity: SeverityLevel): number {
  return SEVERITY_ORDER.indexOf(severity);
}

/** The most severe of *severities*, or null if there are none. */
export function worstSeverity(severities: Iterable<SeverityLevel>): null | SeverityLevel {
  let worst: null | SeverityLevel = null;
  for (const severity of severities) {
    if (worst === null || severityRank(severity) < severityRank(worst)) worst = severity;
  }
  return worst;
}

/** Sorts copies of *items* most severe first, keeping the original order within a severity. */
export function sortBySeverity<T>(
  items: readonly T[],
  severityOf: (item: T) => null | SeverityLevel,
) {
  // Items with no severity (e.g. a finding with no vulnerabilities) go last.
  const rank = (item: T) => {
    const severity = severityOf(item);
    return severity === null ? SEVERITY_ORDER.length : severityRank(severity);
  };
  return [...items].sort((a, b) => rank(a) - rank(b));
}

export function findingSeverity(finding: CodeFinding): null | SeverityLevel {
  return worstSeverity(finding.vulnerabilities.map((v) => v.severity));
}

export type SeverityCounts = Record<SeverityLevel, number>;

export interface SiteIssueSummary {
  /** Issues by severity: code vulnerabilities, header findings and cookie issues. */
  counts: SeverityCounts;
  /** Code that couldn't be analysed, so may hide issues. */
  errors: number;
  /** Rule hits: places to look, not confirmed issues, so not counted by severity. */
  ruleHits: number;
  total: number;
  /** The most severe issue that isn't just informational, or null if there's none. */
  worst: Exclude<SeverityLevel, 'info'> | null;
}

/**
 * How a page is marked in the page list: its worst issue, or "review" when it
 * has only rule hits or code the model couldn't analyse, which still need a
 * person to check them. Only a page with nothing at all is "clean".
 */
export type PageStatus = 'clean' | 'review' | NonNullable<SiteIssueSummary['worst']>;

export function pageStatus(summary: SiteIssueSummary): PageStatus {
  if (summary.worst) return summary.worst;
  return summary.ruleHits > 0 || summary.errors > 0 ? 'review' : 'clean';
}

/** Most to least in need of attention. */
export const PAGE_STATUS_ORDER: readonly PageStatus[] = [
  'critical',
  'high',
  'medium',
  'low',
  'review',
  'clean',
];

type Verdicts = ReadonlyMap<string, ChecklistItem>;

function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, info: 0, low: 0, medium: 0 };
}

/**
 * Every issue on a page, from all its checks. Anything marked a false
 * positive on the checklist is left out.
 */
export function summarizeSite(site: Site, verdicts: Verdicts = new Map()): SiteIssueSummary {
  const dismissed = (fingerprint?: string) =>
    fingerprint !== undefined && verdicts.get(fingerprint)?.status === 'false_positive';

  const severities: SeverityLevel[] = [
    ...site.code_analysis
      .filter((f) => !dismissed(f.fingerprint))
      .flatMap((f) => f.vulnerabilities.map((v) => v.severity)),
    ...site.header_analysis.filter((h) => !dismissed(h.fingerprint)).map((h) => h.severity),
    ...site.cookie_analysis
      .flatMap((c) => c.issues)
      .filter((i) => !dismissed(i.fingerprint))
      .map((i) => i.severity),
  ];

  const counts = emptyCounts();
  for (const severity of severities) counts[severity]++;
  const worst = worstSeverity(severities.filter((s) => s !== 'info'));

  return {
    counts,
    errors: site.code_analysis_errors.length,
    ruleHits: site.prefilter_candidates.filter((c) => !dismissed(c.fingerprint)).length,
    total: severities.length,
    worst: worst === 'info' ? null : worst,
  };
}

/** The summaries of several pages added together. */
export function summarizeSites(sites: Site[], verdicts?: Verdicts): SiteIssueSummary {
  const total: SiteIssueSummary = {
    counts: emptyCounts(),
    errors: 0,
    ruleHits: 0,
    total: 0,
    worst: null,
  };
  for (const site of sites) {
    const summary = summarizeSite(site, verdicts);
    for (const severity of SEVERITY_ORDER) total.counts[severity] += summary.counts[severity];
    total.errors += summary.errors;
    total.ruleHits += summary.ruleHits;
    total.total += summary.total;
  }
  const worst = worstSeverity(SEVERITY_ORDER.filter((s) => s !== 'info' && total.counts[s] > 0));
  total.worst = worst === 'info' ? null : worst;
  return total;
}
