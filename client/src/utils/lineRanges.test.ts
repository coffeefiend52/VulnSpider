import { describe, expect, it } from 'vitest';

import { formatLines } from './lineRanges';

describe('formatLines', () => {
  it('collapses consecutive lines into a range', () => {
    expect(formatLines([93, 94, 95, 96, 97])).toBe('lines 93–97');
  });

  it('mixes single lines and ranges', () => {
    expect(formatLines([3, 7, 8, 9, 12])).toBe('lines 3, 7–9, 12');
  });

  it('keeps two lines in a row as a range', () => {
    expect(formatLines([4, 5])).toBe('lines 4–5');
  });

  it('sorts and drops duplicates', () => {
    expect(formatLines([12, 3, 4, 3])).toBe('lines 3–4, 12');
  });

  it('says "line" for one line and nothing for none', () => {
    expect(formatLines([42])).toBe('line 42');
    expect(formatLines([])).toBe('');
  });
});
