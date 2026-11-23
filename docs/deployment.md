# CyberShark Defense — Deployment Guide

## 1. Deployment Topology
CyberShark Defense is designed to deploy cleanly in two modes:
1. **Local Developer / Single-Node Standalone Mode**:
   - Pure Python 3 (FastAPI, SQLite, CyberShark Indexed In-Memory/Disk Event Store).
   - React + Vite frontend served via Node/Vite or NGINX.
   - Ideal for student capstone evaluation, offline development, and unit/integration testing.
2. **Production Multi-Container Mode (Docker Compose)**:
   - FastAPI Replicas behind NGINX load balancer.
   - PostgreSQL 16 database.
   - OpenSearch 2.x cluster with OpenSearch Dashboards.
   - Redis for durable stream queueing.

---

## 2. Docker Compose Configuration (`docker-compose.yml`)

```yaml
version: '3.8'

services:
  cybershark-db:
    image: postgres:16-alpine
    container_name: cybershark-db
    environment:
      POSTGRES_DB: cybershark
      POSTGRES_USER: cybershark_user
      POSTGRES_PASSWORD: ${DB_PASSWORD:-CyberSharkSecure2026!}
    volumes:
      - pgdata:/var/lib/postgresql/data
    ports:
      - "5432:5432"

  cybershark-backend-1:
    build:
      context: ./backend
      dockerfile: Dockerfile
    container_name: cybershark-backend-1
    environment:
      DATABASE_URL: postgresql://cybershark_user:${DB_PASSWORD:-CyberSharkSecure2026!}@cybershark-db:5432/cybershark
      JWT_SECRET: ${JWT_SECRET:-CyberSharkJwtSecretKey2026}
    depends_on:
      - cybershark-db

  cybershark-backend-2:
    build:
      context: ./backend
      dockerfile: Dockerfile
    container_name: cybershark-backend-2
    environment:
      DATABASE_URL: postgresql://cybershark_user:${DB_PASSWORD:-CyberSharkSecure2026!}@cybershark-db:5432/cybershark
      JWT_SECRET: ${JWT_SECRET:-CyberSharkJwtSecretKey2026}
    depends_on:
      - cybershark-db

  cybershark-nginx:
    image: nginx:alpine
    container_name: cybershark-nginx
    ports:
      - "8080:80"
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/nginx.conf:ro
    depends_on:
      - cybershark-backend-1
      - cybershark-backend-2

  cybershark-frontend:
    build:
      context: .
      dockerfile: Dockerfile.frontend
    container_name: cybershark-frontend
    ports:
      - "3000:80"
    depends_on:
      - cybershark-nginx

volumes:
  pgdata:
```

---

## 3. Local Quickstart Commands

```bash
# 1. Start Python Backend (FastAPI on Port 8080)
.\venv\Scripts\python -m uvicorn backend.main:app --host 0.0.0.0 --port 8080 --reload

# 2. Run Python Forwarder on Endpoint
.\venv\Scripts\python -m cybershark_forwarder.forwarder --server http://localhost:8080

# 3. Start Frontend Console (Port 5173)
npm.cmd run dev
```
