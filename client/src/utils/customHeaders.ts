/**
 * Custom request headers for a scan: the user's own for the site, such as
 * credentials. The server sends them only to the scanned site's origin and
 * never saves their values. These rules match its checks (app.py
 * _validate_custom_headers), so a mistake shows on the field rather than as
 * an error from the server.
 */

export interface HeaderRow {
  /** Stable across edits, for React keys. */
  id: number;
  name: string;
  value: string;
}

export interface HeaderRowErrors {
  name?: string;
  value?: string;
}

export const MAX_CUSTOM_HEADERS = 20;
const MAX_VALUE_LENGTH = 8192;

// An RFC 9110 token.
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHARACTERS = /[\x00-\x08\x0a-\x1f\x7f]/;

/** Set by the HTTP library itself: they decide how a request is framed or routed. */
const FORBIDDEN = new Set([
  'connection',
  'content-length',
  'expect',
  'host',
  'keep-alive',
  'proxy-authorization',
  'proxy-connection',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

/** Names offered as the user types; any valid name can be used. */
export const COMMON_HEADER_NAMES = [
  'Authorization',
  'Cookie',
  'X-API-Key',
  'X-Auth-Token',
  'X-CSRF-Token',
  'Accept-Language',
  'User-Agent',
  'Referer',
];

let nextId = 1;

export function newHeaderRow(name = '', value = ''): HeaderRow {
  return { id: nextId++, name, value };
}

function isBlank(row: HeaderRow) {
  return row.name.trim() === '' && row.value.trim() === '';
}

/** Each row's problems, by row id; rows left completely empty are ignored. */
export function validateHeaderRows(rows: HeaderRow[]): Map<number, HeaderRowErrors> {
  const errors = new Map<number, HeaderRowErrors>();
  const seen = new Set<string>();
  for (const row of rows) {
    if (isBlank(row)) continue;
    const name = row.name.trim();
    const value = row.value.trim();
    const rowErrors: HeaderRowErrors = {};

    if (!name) rowErrors.name = 'Enter a header name';
    else if (!HEADER_NAME.test(name)) rowErrors.name = 'Letters, digits and - only, no spaces';
    else if (FORBIDDEN.has(name.toLowerCase())) rowErrors.name = 'Set by the scanner';
    else if (seen.has(name.toLowerCase())) rowErrors.name = 'Already added';
    if (name) seen.add(name.toLowerCase());

    if (!value) rowErrors.value = 'Enter a value';
    else if (CONTROL_CHARACTERS.test(value)) rowErrors.value = 'No line breaks';
    else if (value.length > MAX_VALUE_LENGTH) rowErrors.value = 'Too long';

    if (rowErrors.name || rowErrors.value) errors.set(row.id, rowErrors);
  }
  return errors;
}

/** The headers as the API takes them, leaving out empty rows. */
export function headersForRequest(rows: HeaderRow[]): Record<string, string> {
  return Object.fromEntries(
    rows.filter((row) => !isBlank(row)).map((row) => [row.name.trim(), row.value.trim()]),
  );
}
