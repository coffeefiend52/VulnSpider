import {
  type Icon,
  IconBolt,
  IconCode,
  IconExternalLink,
  IconFileText,
  IconForms,
  IconKey,
  IconLink,
  IconMessage,
  IconPackage,
  type IconProps,
} from '@tabler/icons-react';
import { createElement } from 'react';

import type { FindingType } from '../types';

const ICONS: Record<FindingType, Icon> = {
  comment: IconMessage,
  form: IconForms,
  link: IconLink,
  package: IconPackage,
  'script:external': IconExternalLink,
  'script:in-element': IconBolt,
  'script:internal': IconCode,
  secret: IconKey,
};

/** The icon for a kind of finding. */
export function FindingTypeIcon({ type, ...props }: { type: FindingType } & IconProps) {
  return createElement(ICONS[type] ?? IconFileText, props);
}
