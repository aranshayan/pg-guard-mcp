import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.ts'],
    globalSetup: ['test/global-setup.ts'],
    testTimeout: 20_000,
    hookTimeout: 120_000,
    // Tests share one database; the fixture data is read-only, so files can
    // still run in parallel.
    fileParallelism: true,
  },
});
