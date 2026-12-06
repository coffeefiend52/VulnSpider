import { createContext, useContext } from 'react';

import type { ChecklistItem } from '../types';

/** The target's checklist items by fingerprint, so findings can show what was decided about them. */
export const VerdictContext = createContext<ReadonlyMap<string, ChecklistItem>>(new Map());

/** The checklist item a finding belongs to, if it has one. */
export function useVerdict(fingerprint?: string): ChecklistItem | undefined {
  const verdicts = useContext(VerdictContext);
  return fingerprint ? verdicts.get(fingerprint) : undefined;
}

/** Class for a finding already dismissed as a false positive, which is shown faded. */
export function dismissedClass(item?: ChecklistItem): string {
  return item?.status === 'false_positive' ? 'is-dismissed' : '';
}
