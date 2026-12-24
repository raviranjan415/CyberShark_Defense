import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

// https://vitejs.dev/config/
export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  build: {
    // Split vendor code so the app shell is small and long-lived vendor chunks are cached by the browser.
    rollupOptions: {
      output: {
        manualChunks(id: string) {
          if (!id.includes('node_modules')) return undefined;
          if (/recharts|d3-|victory/.test(id)) return 'vendor-charts';
          if (/lucide-react/.test(id)) return 'vendor-icons';
          if (/react-hook-form|zod|@hookform/.test(id)) return 'vendor-forms';
          if (/react-dom|react-router|\/react\/|scheduler/.test(id)) return 'vendor-react';
          return undefined;
        },
      },
    },
  },
  server: {
    host: process.env.CYBERSHARK_FRONTEND_HOST || '127.0.0.1',
    port: Number(process.env.CYBERSHARK_FRONTEND_PORT || 3000),
    open: false,
    fs: { deny: ['.env', '.env.*', '*.{crt,pem,key,db,sqlite,sqlite3,jsonl}', '**/.git/**', '**/data/**', '**/backups/**', '**/archives/**', '**/initial_credentials.txt'] },
    proxy: {
      '/api': {
        target: process.env.CYBERSHARK_VITE_API_TARGET || 'http://127.0.0.1:8080',
        changeOrigin: true,
        secure: false,
      },
      '/ws': {
        target: (process.env.CYBERSHARK_VITE_API_TARGET || 'http://127.0.0.1:8080').replace(/^http/, 'ws'),
        ws: true,
      },
    },
  },
});
