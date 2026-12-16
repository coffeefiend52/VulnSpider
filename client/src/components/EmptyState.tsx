import type { ReactNode } from 'react';

import { Group, Text } from '@mantine/core';
import { IconCircleCheck, IconInfoCircle } from '@tabler/icons-react';

interface EmptyStateProps {
  children: ReactNode;
  /**
   * "clear" when the check ran fully and found nothing; "partial" when
   * nothing was found but the check didn't see everything.
   */
  kind?: 'clear' | 'partial';
}

/** What an empty list shows: a tick only when nothing was missed. */
export function EmptyState({ children, kind = 'clear' }: EmptyStateProps) {
  const Icon = kind === 'clear' ? IconCircleCheck : IconInfoCircle;
  return (
    <Group c="dimmed" gap="xs" justify="center" mt="xl" wrap="nowrap">
      <Icon
        aria-hidden
        color={kind === 'clear' ? 'var(--mantine-color-forest-4)' : undefined}
        size={18}
        style={{ flexShrink: 0 }}
      />
      <Text inherit ta="center">
        {children}
      </Text>
    </Group>
  );
}
