import { onTestFinished, vi } from 'vitest';

/** Stubs the object URL methods, which jsdom lacks, and restores them after the current test. */
export function stubObjectUrl(create: (blob: Blob) => string = () => 'blob:test') {
  const original = { create: URL.createObjectURL, revoke: URL.revokeObjectURL };
  const stub = { create: vi.fn(create), revoke: vi.fn() };
  URL.createObjectURL = stub.create as typeof URL.createObjectURL;
  URL.revokeObjectURL = stub.revoke;
  onTestFinished(() => {
    URL.createObjectURL = original.create;
    URL.revokeObjectURL = original.revoke;
  });
  return stub;
}
