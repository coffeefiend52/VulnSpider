import type { ReactNode } from 'react';

import { Text, Title, type TitleProps } from '@mantine/core';

/*
 * The app's type scale, so each level looks the same everywhere:
 *
 *   PageTitle       what the page is: "Site overview", a page's path
 *   SectionHeading  a part of a page: "Site checks", "Vulnerabilities"
 *   card titles     Text size="sm" fw={600}
 *   body            Text size="sm"
 *   SectionLabel    a small label over a block, e.g. "Code" over a snippet
 *   metadata        Text size="xs" c="dimmed": counts, dates, locations
 */

/** The title of the page or view, one per screen. */
export function PageTitle(props: Omit<TitleProps, 'order' | 'size'>) {
  return <Title order={2} size="h3" {...props} />;
}

/** A heading for one part of a page. */
export function SectionHeading(props: Omit<TitleProps, 'order' | 'size'>) {
  return <Title mb="xs" order={3} size="h5" {...props} />;
}

/** A small uppercase label over a block of content, such as a code snippet. */
export function SectionLabel({ children }: { children: ReactNode }) {
  return (
    <Text c="dimmed" fw={600} lts={0.4} mb="xxs" size="xs" tt="uppercase">
      {children}
    </Text>
  );
}
