import { describe, expect, it, vi } from 'vitest';
import {
  failSpaceImport,
  finishSpaceImport,
  getSpaceImport,
  startSpaceImport,
  updateSpaceImport,
} from './spaceImportProgress.js';

describe('space import progress', () => {
  it('reports monotonic progress only to the user who started the import', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-09-02T10:00:00Z'));
    startSpaceImport('job-owner', 'user-a');
    vi.advanceTimersByTime(1_250);
    updateSpaceImport('job-owner', { phase: 'scanning', percent: 48, processedFiles: 12, totalFiles: 25 });
    updateSpaceImport('job-owner', { percent: 30 });

    expect(await getSpaceImport('job-owner', 'user-b')).toBeUndefined();
    expect(await getSpaceImport('job-owner', 'user-a')).toEqual({
      id: 'job-owner',
      phase: 'scanning',
      percent: 48,
      processedFiles: 12,
      totalFiles: 25,
      elapsedMs: 1_250,
      done: false,
    });
    vi.useRealTimers();
  });

  it('marks completed and failed imports as terminal', async () => {
    startSpaceImport('job-done', 'user');
    finishSpaceImport('job-done');
    expect(await getSpaceImport('job-done', 'user')).toMatchObject({ phase: 'done', percent: 100, done: true });

    startSpaceImport('job-error', 'user');
    failSpaceImport('job-error', 'clone failed');
    expect(await getSpaceImport('job-error', 'user')).toMatchObject({ phase: 'error', done: true, error: 'clone failed' });
  });
});
