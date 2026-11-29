import { Anchor, Button, Paper, PasswordInput, Stack, Text, TextInput, Title } from '@mantine/core';
import { IconLock, IconUserPlus } from '@tabler/icons-react';
import { useState } from 'react';

import { AuthError, login, register } from '../api';

type Mode = 'register' | 'sign-in';

interface AuthPageProps {
  onSignedIn: (username: string) => void;
}

const MIN_PASSWORD_LENGTH = 8;

export function AuthPage({ onSignedIn }: AuthPageProps) {
  const [mode, setMode] = useState<Mode>('sign-in');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [error, setError] = useState<null | string>(null);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [submitting, setSubmitting] = useState(false);

  const registering = mode === 'register';

  const switchMode = (next: Mode) => {
    setMode(next);
    setError(null);
    setFieldErrors({});
    setPassword('');
    setConfirm('');
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setFieldErrors({});

    if (registering && password !== confirm) {
      setFieldErrors({ confirm: 'Passwords do not match' });
      return;
    }

    setSubmitting(true);
    try {
      const signedIn = await (registering ? register : login)(username.trim(), password);
      onSignedIn(signedIn);
    } catch (err) {
      if (err instanceof AuthError) {
        setError(err.message);
        setFieldErrors(
          Object.fromEntries(
            Object.entries(err.fieldErrors).map(([field, messages]) => [field, messages[0]]),
          ),
        );
      } else {
        setError('Could not reach the server.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="scan-form-wrapper">
      <Paper className="scan-form-card" p="xl" radius="md">
        <form onSubmit={handleSubmit}>
          <Stack gap="md">
            <div>
              <Title order={3}>{registering ? 'Create an account' : 'Sign in'}</Title>
              <Text c="dimmed" size="sm">
                {registering
                  ? 'Your targets, scans and checklists are private to your account.'
                  : 'Sign in to see your targets, scans and checklists.'}
              </Text>
            </div>
            <TextInput
              autoComplete="username"
              autoFocus
              description={
                registering ? "3-32 characters: letters, numbers, '.', '_' or '-'" : undefined
              }
              error={fieldErrors.username}
              label="Username"
              onChange={(e) => setUsername(e.currentTarget.value)}
              required
              value={username}
            />
            <PasswordInput
              autoComplete={registering ? 'new-password' : 'current-password'}
              description={registering ? `At least ${MIN_PASSWORD_LENGTH} characters` : undefined}
              error={fieldErrors.password}
              label="Password"
              minLength={registering ? MIN_PASSWORD_LENGTH : undefined}
              onChange={(e) => setPassword(e.currentTarget.value)}
              required
              value={password}
            />
            {registering && (
              <PasswordInput
                autoComplete="new-password"
                error={fieldErrors.confirm}
                label="Confirm password"
                onChange={(e) => setConfirm(e.currentTarget.value)}
                required
                value={confirm}
              />
            )}
            {error && Object.keys(fieldErrors).length === 0 && (
              <Text c="red" role="alert" size="sm">
                {error}
              </Text>
            )}
            <Button
              leftSection={registering ? <IconUserPlus size={16} /> : <IconLock size={16} />}
              loading={submitting}
              type="submit"
            >
              {registering ? 'Create account' : 'Sign in'}
            </Button>
            <Text size="sm" ta="center">
              {registering ? 'Already have an account? ' : 'New here? '}
              <Anchor
                component="button"
                onClick={() => switchMode(registering ? 'sign-in' : 'register')}
                type="button"
              >
                {registering ? 'Sign in' : 'Create an account'}
              </Anchor>
            </Text>
          </Stack>
        </form>
      </Paper>
    </div>
  );
}
