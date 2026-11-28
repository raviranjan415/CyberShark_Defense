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
  server: {
    host: process.env.CYBERSHARK_FRONTEND_HOST || '0.0.0.0',
    port: Number(process.env.CYBERSHARK_FRONTEND_PORT || 3000),
    open: false,
    proxy: {
      '/api': {
        target: process.env.CYBERSHARK_VITE_API_TARGET || 'http://127.0.0.1:8080',
        changeOrigin: true,
        secure: false,
      },
      '/ws': {
        target: 'ws://127.0.0.1:8080',
        ws: true,
      },
    },
  },
});
