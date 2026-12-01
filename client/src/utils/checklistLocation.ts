import type { ChecklistItem } from '../types';

import { plural } from './plural';

function pageCount(pages: string[]) {
  return plural(pages.length, 'page');
}

/** Where an item applies, e.g. "Site-wide · seen on 12 pages" (mirrors db.describe_location). */
export function describeLocation(item: ChecklistItem): string {
  if (item.scope === 'site') return `Site-wide · seen on ${pageCount(item.pages)}`;
  if (item.scope === 'script') return `${item.resource} · loaded by ${pageCount(item.pages)}`;
  return item.pages.length === 1 ? item.pages[0] : pageCount(item.pages);
}
