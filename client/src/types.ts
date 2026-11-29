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
  ScansResponse,
  SessionResponse,
  Site,
  SseDoneEvent,
  SseErrorEvent,
  SsePageEvent,
  Target,
  TargetsResponse,
  Vulnerability,
} from './types.generated';

import type {
  CodeFinding,
  RobotsTxtResult,
  Site,
  SseDoneEvent,
  Vulnerability,
} from './types.generated';

export type SeverityLevel = Vulnerability['severity'];
export type FindingType = CodeFinding['type'];

export interface ScanData {
  certificate: SseDoneEvent['certificate'];
  robots_txt: null | RobotsTxtResult;
  sites: Site[];
}

export interface PathCardStats {
  critical: number;
  high: number;
  medium: number;
  total: number;
  vulnerabilities: number;
}

export interface OverallStatsData {
  critical: number;
  high: number;
  low: number;
  medium: number;
  totalFindings: number;
  totalPages: number;
}

export type ViewMode = 'code' | 'findings';

export type FindingTabKey =
  | 'all'
  | 'comments'
  | 'forms'
  | 'scripts'
  | 'secrets'
  | 'vulnerabilities';
