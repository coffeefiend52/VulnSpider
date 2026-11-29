import { describe, expect, it } from 'vitest';

import { describeApiError } from './api';

describe('describeApiError', () => {
  it('passes a message through', () => {
    expect(describeApiError('Could not reach Ollama', 'fallback')).toBe('Could not reach Ollama');
  });

  it('flattens per-field validation messages instead of showing [object Object]', () => {
    const error = {
      max_pages: ['Must be greater than or equal to 1 and less than or equal to 200.'],
      model: ["Model 'gpt-4' isn't installed in Ollama."],
    };

    expect(describeApiError(error, 'fallback')).toBe(
      "Must be greater than or equal to 1 and less than or equal to 200. Model 'gpt-4' isn't installed in Ollama.",
    );
  });

  it('falls back when there is nothing usable', () => {
    expect(describeApiError(undefined, 'Scan failed (500)')).toBe('Scan failed (500)');
    expect(describeApiError({}, 'Scan failed (500)')).toBe('Scan failed (500)');
  });
});
