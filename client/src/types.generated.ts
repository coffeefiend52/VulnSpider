// AUTO-GENERATED — do not edit by hand.
// Run `npm run gen:types` (after `make schema` in server/) to regenerate.

export interface ChecklistResponse {
  items: ChecklistItem[];
}
export interface ChecklistItem {
  fingerprint: string;
  first_seen_scan_id: number;
  in_latest_scan: 'found' | 'missing' | 'not_checked';
  kind: string;
  last_seen_scan_id: number;
  notes: string;
  pages: string[];
  resource: string;
  scope: 'site' | 'script' | 'page';
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'open' | 'confirmed' | 'false_positive' | 'fixed';
  title: string;
}
export interface ModelsResponse {
  default: string;
  models: string[];
}
export interface ScanResults {
  done: SseDoneEvent | null;
  last_seq: number;
  pages: Site[];
  scan: ScanSummary;
  skipped: SseSkippedEvent[];
}
export interface SseDoneEvent {
  certificate: {
    [k: string]: unknown;
  } | null;
  pages_not_visited: number;
  robots_txt: RobotsTxtResult | null;
  type: 'done';
}
export interface RobotsTxtResult {
  crawl_delay: number | null;
  found: boolean;
  raw: string | null;
  rules: RobotsTxtRule[];
  sitemaps: string[];
  unreachable: boolean;
}
export interface RobotsTxtRule {
  allowed: string[];
  disallowed: string[];
  user_agent: string;
}
export interface Site {
  code_analysis: CodeFinding[];
  code_analysis_errors: CodeAnalysisError[];
  cookie_analysis: CookieFinding[];
  header_analysis: HeaderFinding[];
  html_content: string;
  links: Link[];
  path: string;
  prefilter_candidates: PrefilterCandidate[];
  response_headers: string[];
  truncated_sources: TruncatedSource[];
}
export interface CodeFinding {
  content: string;
  fingerprint?: string;
  lines: number | number[];
  source: string;
  type:
    | 'comment'
    | 'form'
    | 'link'
    | 'package'
    | 'secret'
    | 'script:external'
    | 'script:internal'
    | 'script:in-element';
  vulnerabilities: Vulnerability[];
}
export interface Vulnerability {
  description: string;
  recommendation: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}
export interface CodeAnalysisError {
  message: string;
  source: string;
}
export interface CookieFinding {
  issues: CookieIssue[];
  name: string;
  raw: string;
}
export interface CookieIssue {
  attribute: string;
  description: string;
  fingerprint?: string;
  recommendation: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
}
export interface HeaderFinding {
  description: string;
  fingerprint?: string;
  header: string;
  present: boolean;
  recommendation: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  value: string | null;
}
export interface Link {
  link: string;
  type: 'absolute' | 'relative';
}
export interface PrefilterCandidate {
  description: string;
  fingerprint?: string;
  kind: string;
  line: number;
  recommendation: string;
  rule_id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  snippet: string;
  source: string;
}
export interface TruncatedSource {
  analyzed_chars: number;
  source: string;
  total_chars: number;
}
export interface ScanSummary {
  base_url: string;
  finished_at: string | null;
  id: number;
  options: {
    [k: string]: unknown;
  };
  page_count: number | null;
  results_stored: boolean;
  skipped_count: number | null;
  started_at: string;
  status: 'running' | 'complete' | 'failed' | 'stopped' | 'interrupted';
  target_id: number;
}
export interface SseSkippedEvent {
  message: string;
  path: string;
  reason: 'error' | 'fetch_failed' | 'not_html' | 'off_site' | 'robots';
  type: 'skipped';
  url: string;
}
export interface ScansResponse {
  scans: Scan[];
}
export interface Scan {
  finished_at: string | null;
  id: number;
  options: {
    [k: string]: unknown;
  };
  page_count: number | null;
  skipped_count: number | null;
  started_at: string;
  status: 'running' | 'complete' | 'failed' | 'stopped' | 'interrupted';
}
export interface SessionResponse {
  username: string;
}
export interface SseErrorEvent {
  message: string;
  type: 'error';
}
export interface SsePageEvent {
  page: Site;
  type: 'page';
}
export interface SseStartedEvent {
  scan_id: number;
  target_id: number;
  type: 'started';
}
export interface TargetsResponse {
  targets: Target[];
}
export interface Target {
  base_url: string;
  created_at: string;
  id: number;
  scan_count: number;
}
