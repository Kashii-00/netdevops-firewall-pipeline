import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Production: Express serves frontend/dist from the same origin. Development: proxy /api to the local backend.
export default defineConfig({
  plugins: [react()],
  build: { outDir: 'dist', sourcemap: false },
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: { '/api': { target: process.env.BACKEND_URL ?? 'http://127.0.0.1:3000', changeOrigin: false } },
  },
});
