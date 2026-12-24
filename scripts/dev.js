import { spawn } from 'child_process';
import path from 'path';
import fs from 'fs';
import http from 'http';
import net from 'net';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = path.resolve(__dirname, '..');

// Load .env cleanly if environment variables are not already provided
const envFilePath = path.join(projectRoot, '.env');
if (fs.existsSync(envFilePath)) {
  const lines = fs.readFileSync(envFilePath, 'utf-8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || !line.includes('=')) continue;
    const idx = line.indexOf('=');
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    if (key && !(key in process.env)) {
      process.env[key] = val;
    }
  }
}

const isWin = process.platform === 'win32';

// 1. Locate python executable in venv
function getPythonPath() {
  const venvPyWin = path.join(projectRoot, 'venv', 'Scripts', 'python.exe');
  const venvPyUnix = path.join(projectRoot, 'venv', 'bin', 'python');
  
  if (isWin && fs.existsSync(venvPyWin)) return venvPyWin;
  if (!isWin && fs.existsSync(venvPyUnix)) return venvPyUnix;
  return isWin ? 'python' : 'python3';
}

const pyPath = getPythonPath();
console.log('\x1b[36m========================================================\x1b[0m');
console.log('\x1b[1m\x1b[32m  CYBERSHARK DEFENSE AI — UNIFIED SOC / SIEM RUNNER\x1b[0m');
console.log('\x1b[36m========================================================\x1b[0m');
console.log(`\x1b[34m[*] Python Executable:\x1b[0m  ${pyPath}`);
console.log(`\x1b[34m[*] Project Directory:\x1b[0m  ${projectRoot}`);

// 2. Start FastAPI Backend Gateway on configured host/port (defaults to 127.0.0.1:8080 for local dev)
const backendHost = process.env.CYBERSHARK_BACKEND_HOST || '127.0.0.1';
function isPortAvailable(port) {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.once('error', () => resolve(false));
    server.once('listening', () => server.close(() => resolve(true)));
    server.listen(port, '127.0.0.1');
  });
}
const preferredBackendPort = process.env.CYBERSHARK_BACKEND_PORT || '8080';
let backendPort = preferredBackendPort;
const portAvailable = await isPortAvailable(Number(preferredBackendPort));
if (!portAvailable) {
  for (const candidate of [8081, 8082, 8083, 8090]) {
    if (await isPortAvailable(candidate)) {
      backendPort = String(candidate);
      break;
    }
  }
}
process.env.CYBERSHARK_BACKEND_PORT = backendPort;
process.env.CYBERSHARK_VITE_API_TARGET = `http://127.0.0.1:${backendPort}`;
console.log(`\x1b[35m[*] Starting FastAPI Gateway on http://${backendHost}:${backendPort}...\x1b[0m`);

const backendArgs = ['-m', 'uvicorn', 'backend.main:app', '--host', backendHost, '--port', backendPort, '--reload', '--reload-dir', 'backend'];

const backend = spawn(pyPath, backendArgs, {
  cwd: projectRoot,
  shell: false,
  env: { ...process.env, PYTHONUNBUFFERED: '1' }
});

backend.stdout.on('data', (data) => {
  const line = data.toString();
  process.stdout.write(`\x1b[35m[BACKEND]\x1b[0m ${line}`);
});

backend.stderr.on('data', (data) => {
  const line = data.toString();
  process.stderr.write(`\x1b[33m[BACKEND]\x1b[0m ${line}`);
});

backend.on('error', (err) => {
  console.error('\x1b[31m[BACKEND ERROR]\x1b[0m Failed to spawn backend process:', err);
});

backend.on('exit', (code) => {
  if (code !== null && code !== 0) {
    console.warn(`\x1b[33m[BACKEND]\x1b[0m Backend exited with code ${code}`);
  }
});

// 3. Helper: Wait for backend port 8080 to become healthy
function waitForBackend(callback, retries = 40) {
  if (retries <= 0) {
    console.warn('\x1b[33m[!] Timeout waiting for backend. Launching frontend console...\x1b[0m');
    return callback();
  }
  const req = http.get(`http://127.0.0.1:${backendPort}/health`, (res) => {
    if (res.statusCode === 200) {
      console.log(`\x1b[32m[+] Backend Gateway is HEALTHY and listening on http://127.0.0.1:${backendPort}\x1b[0m`);
      callback();
    } else {
      setTimeout(() => waitForBackend(callback, retries - 1), 400);
    }
  });
  req.on('error', () => {
    setTimeout(() => waitForBackend(callback, retries - 1), 400);
  });
  req.end();
}

// 4. Start Vite Frontend Dev Server & Telemetry Forwarder
let frontend = null;
let forwarder = null;

waitForBackend(() => {
  console.log('\x1b[32m[*] Spawning Endpoint Telemetry Forwarder Daemon...\x1b[0m');
  forwarder = spawn(pyPath, ['-m', 'cybershark_forwarder.forwarder'], {
    cwd: projectRoot,
    shell: false,
    env: {
      ...process.env,
      PYTHONUNBUFFERED: '1',
      CYBERSHARK_SERVER: `http://127.0.0.1:${backendPort}`,
    }
  });

  forwarder.stdout.on('data', (data) => {
    process.stdout.write(`\x1b[36m[FORWARDER]\x1b[0m ${data}`);
  });
  forwarder.stderr.on('data', (data) => {
    process.stderr.write(`\x1b[33m[FORWARDER]\x1b[0m ${data}`);
  });

  const viteJs = path.join(projectRoot, 'node_modules', 'vite', 'bin', 'vite.js');
  const frontendHost = process.env.CYBERSHARK_FRONTEND_HOST || '127.0.0.1';
  const frontendPort = process.env.CYBERSHARK_FRONTEND_PORT || '3000';
  console.log(`\x1b[36m[*] Launching Frontend Console on http://localhost:${frontendPort}...\x1b[0m`);
  process.env.HOST = frontendHost;
  process.env.PORT = frontendPort;

  frontend = spawn(process.execPath, [viteJs, '--host', frontendHost, '--port', frontendPort], {
    cwd: projectRoot,
    shell: false,
    stdio: 'inherit'
  });

  frontend.on('error', (err) => {
    console.error('\x1b[31m[FRONTEND ERROR]\x1b[0m Failed to start frontend:', err);
  });
});

// 5. Clean shutdown handler
let isCleaningUp = false;
function cleanup() {
  if (isCleaningUp) return;
  isCleaningUp = true;
  console.log('\n\x1b[33m[*] Stopping all CyberShark Defense services...\x1b[0m');

  if (forwarder && forwarder.pid) {
    try {
      if (isWin) {
        spawn('taskkill', ['/pid', String(forwarder.pid), '/T', '/F'], { shell: false, stdio: 'ignore' });
      } else {
        forwarder.kill('SIGTERM');
      }
    } catch (_) {}
  }

  if (backend && backend.pid) {
    try {
      if (isWin) {
        spawn('taskkill', ['/pid', String(backend.pid), '/T', '/F'], { shell: false, stdio: 'ignore' });
      } else {
        backend.kill('SIGTERM');
      }
    } catch (_) {}
  }

  if (frontend && frontend.pid) {
    try {
      if (isWin) {
        spawn('taskkill', ['/pid', String(frontend.pid), '/T', '/F'], { shell: false, stdio: 'ignore' });
      } else {
        frontend.kill('SIGTERM');
      }
    } catch (_) {}
  }

  setTimeout(() => process.exit(0), 500);
}

process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);
