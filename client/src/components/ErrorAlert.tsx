import type { ReactNode } from 'react';

import { Alert } from '@mantine/core';
import { IconAlertCircle } from '@tabler/icons-react';

interface ErrorAlertProps {
  children: ReactNode;
  /** Shows a close button; leave out for errors that clear themselves. */
  onClose?: () => void;
  title?: string;
}

/**
 * How the app reports an error that belongs to a page or a form as a whole,
 * e.g. a failed load or save. A single field's error goes on that field, and
 * a scan's progress goes in notifications.
 */
export function ErrorAlert({ children, onClose, title }: ErrorAlertProps) {
  return (
    <Alert
      color="red"
      icon={<IconAlertCircle size={16} />}
      onClose={onClose}
      role="alert"
      title={title}
      variant="light"
      withCloseButton={onClose !== undefined}
    >
      {children}
    </Alert>
  );
}
