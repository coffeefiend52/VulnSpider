import { describe, expect, it } from 'vitest';

import { type HeaderRow, headersForRequest, validateHeaderRows } from './customHeaders';

let id = 0;
const row = (name: string, value: string): HeaderRow => ({ id: ++id, name, value });

describe('validateHeaderRows', () => {
  it('accepts valid headers and ignores rows left empty', () => {
    expect(
      validateHeaderRows([row('Authorization', 'Bearer abc'), row('', ''), row('X-Api-Key', 'k')]),
    ).toEqual(new Map());
  });

  it.each([
    ['Bad Name', 'x', { name: 'Letters, digits and - only, no spaces' }],
    ['Host', 'x', { name: 'Set by the scanner' }],
    ['content-length', '1', { name: 'Set by the scanner' }],
    ['', 'orphan value', { name: 'Enter a header name' }],
    ['X-Token', '', { value: 'Enter a value' }],
    ['X-Token', 'a\nb', { value: 'No line breaks' }],
  ])('flags %j: %j', (name, value, expected) => {
    const bad = row(name, value);

    expect(validateHeaderRows([bad]).get(bad.id)).toEqual(expected);
  });

  it('flags a name given twice, whatever its case', () => {
    const second = row('authorization', 'b');

    const errors = validateHeaderRows([row('Authorization', 'a'), second]);

    expect([...errors.keys()]).toEqual([second.id]);
    expect(errors.get(second.id)).toEqual({ name: 'Already added' });
  });
});

describe('headersForRequest', () => {
  it('trims names and values and leaves out empty rows', () => {
    expect(headersForRequest([row(' X-A ', ' 1 '), row('', '')])).toEqual({ 'X-A': '1' });
  });
});
