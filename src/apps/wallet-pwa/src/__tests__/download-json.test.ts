import { describe, it, expect, vi, afterEach } from 'vitest';
import { downloadJson } from '../utils/download-json';

afterEach(() => vi.restoreAllMocks());

describe('downloadJson (#357 pre-reset export)', () => {
  it('saves the value as a pretty-printed JSON file with the given name and releases the URL', async () => {
    let blob: Blob | undefined;
    const create = vi.fn((b: Blob) => {
      blob = b;
      return 'blob:test';
    });
    const revoke = vi.fn();
    Object.assign(URL, { createObjectURL: create, revokeObjectURL: revoke });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    downloadJson({ a: 1 }, 'report.json');

    expect(click).toHaveBeenCalledTimes(1);
    expect(click.mock.contexts[0]).toMatchObject({ download: 'report.json' });
    expect(await blob!.text()).toBe('{\n  "a": 1\n}');
    expect(revoke).toHaveBeenCalledWith('blob:test');
  });
});
