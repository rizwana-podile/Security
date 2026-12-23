# SECUREGUARD Backend

This is the **Backend** portion of the SECUREGUARD monorepo, extracted for independent GitHub repository / PR workflow.

## Contents
- `apps/api` - Express REST API + WebSocket server
- `services/*` - Microservices (analytics, audit, notification, reporting, threat-intelligence)
- `packages/security` - Crypto, JWT, RBAC
- `packages/logger` - Structured logger
- `packages/database` - Database engine & schemas (also in database package)
- `packages/types`, `config`, `utilities`, `validation` - Shared packages
- `docs/pull-requests` - Backend / API / services / core PRs

## Quick Start
```bash
npm install
npm run dev
```

## Lines of Code
```bash
npm run loc
```

## Reconstructing Full Monorepo
Copy the contents of this `backend/` folder together with `frontend/` and `database/` folders into a single root. The directory structure will reconstruct the original monorepo correctly.

---

## Monorepo Structure & Testing

This repository contains both the TypeScript backend (`apps/api`, `services/*`, `packages/*`) and the React frontend (`frontend/`).

```bash
npm install
npm run build
npm run typecheck
npx vitest run
```

## Local Verification Commands

```bash
# Backend build, typecheck, and Vitest suite
npm run build
npm run typecheck
npx vitest run

# Frontend typecheck
npm --prefix frontend run typecheck
```
