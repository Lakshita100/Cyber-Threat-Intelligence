# Frontend

React-based analyst dashboard built with Vite + TypeScript.

## Features

- **Summary cards** - total findings plus counts by severity and indicator type.
- **Findings table** - indicator, type, source, NVD CVSS, risk score, and timestamp, sorted newest-first with pagination.
- **Filters** - severity and indicator type drop-downs backed by the `/findings` API.

## Stack

- React 18 + TypeScript (strict)
- Vite 5 dev server with `/api` proxy to the backend
- nginx production image (`infrastructure/frontend/Dockerfile`) that serves the
  static build and reverse-proxies `/api/*` to the `api` service

## Run

```text
# dev (http://localhost:5173, /api proxied to localhost:8000)
npm install
npm run dev

# production (docker compose)
docker compose up --build frontend   # http://localhost:3000
```

## Build

```text
npm run build   # emits dist/
```

## API proxy

In development, `vite.config.ts` rewrites `/api/*` to `http://localhost:8000/*`
(override with `VITE_API_TARGET`). In Docker, nginx performs the same rewrite
to the `api` service.