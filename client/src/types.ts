export type {
  ChecklistItem,
  ChecklistResponse,
  CodeAnalysisError,
  CodeFinding,
  CookieFinding,
  CookieIssue,
  HeaderFinding,
  Link,
  ModelsResponse,
  PrefilterCandidate,
  RobotsTxtResult,
  RobotsTxtRule,
  Scan,
  ScanResults,
  ScansResponse,
  ScanSummary,
  SessionResponse,
  Site,
  SseDoneEvent,
  SseErrorEvent,
  SsePageEvent,
  SseSkippedEvent,
  SseStartedEvent,
  Target,
  TargetsResponse,
  TruncatedSource,
  Vulnerability,
} from './types.generated';

import type {
  CodeFinding,
  RobotsTxtResult,
  Site,
  SseDoneEvent,
  SseSkippedEvent,
  Vulnerability,
} from './types.generated';

export type SeverityLevel = Vulnerability['severity'];
export type FindingType = CodeFinding['type'];

export interface ScanData {
  certificate: SseDoneEvent['certificate'];
  /** Links left unvisited because the page limit was reached; null until the scan finishes. */
  pagesNotVisited: null | number;
  robots_txt: null | RobotsTxtResult;
  sites: Site[];
  /** Pages that were found but produced no results, and why. */
  skipped: SseSkippedEvent[];
}

export type ViewMode = 'code' | 'findings';

export type FindingTabKey =
  | 'all'
  | 'comments'
  | 'forms'
  | 'scripts'
  | 'secrets'
  | 'vulnerabilities';
