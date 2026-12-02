import path from 'node:path';
import { defineConfig } from 'vitest/config';

export default defineConfig({
  resolve: {
    alias: { '@netdevops/pipeline': path.resolve(import.meta.dirname, '../pipeline/src/index.ts') },
  },
  test: {
    include: ['*.test.ts'],
    environment: 'node',
    testTimeout: 120000,
    hookTimeout: 60000,
  },
});
