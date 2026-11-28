import type { FindingType } from '../types';

const ICONS: Record<FindingType, string> = {
  comment: '💬',
  form: '📝',
  link: '🌐',
  package: '📦',
  'script:external': '🔗',
  'script:in-element': '⚡',
  'script:internal': '📜',
  secret: '🔐',
};

export function getTypeIcon(type: FindingType): string {
  return ICONS[type] || '📄';
}
