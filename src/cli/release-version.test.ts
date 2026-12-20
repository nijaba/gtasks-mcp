import { describe, expect, test } from 'bun:test';
import { releaseVersion } from './queries.ts';

describe('releaseVersion (proposed D62)', () => {
  test('adds the commit from .release as build metadata', () => {
    const file = 'sha=5152ca517081f158db861930d5e713a45d72dc66\nref=fix/alllists-paging\nbuilt=2026-12-19T13:31:32Z\n';
    expect(releaseVersion('2.0.0', file)).toBe('2.0.0+5152ca517081');
  });
  test('is the package version without a .release file', () => {
    expect(releaseVersion('2.0.0', undefined)).toBe('2.0.0');
  });
  test('ignores a sha line that is not a commit', () => {
    expect(releaseVersion('2.0.0', 'sha=main; rm -rf\n')).toBe('2.0.0');
  });
});
