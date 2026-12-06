# Compliance Scanner (PDPA + OWASP) for Malaysian online shops

Enter a shop URL and/or a GitHub repo. The app collects evidence, checks it against the rules in `backend/rules/*.yaml`,
computes a deterministic score, and has an LLM (Groq, falling back to NVIDIA NIM) explain the top risks in English and
Bahasa Malaysia with step-by-step fixes. For repo findings it can open a pull request (new branch, never merged automatically).

## Setup

1. Root `.env` needs: `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY`, `SUPABASE_SECRET_KEY`, `GROQ_API_KEY`, `GROQ_LLM_MODEL`,
   `NVIDIA_NIM_API_KEY`, `NVIDIA_NIM_LLM_MODEL`.
2. Run `backend/supabase/migrations/001_init.sql` in the Supabase SQL editor.
3. Supabase dashboard, Authentication:
   - Providers > enable **Google** (Google Cloud OAuth client, type Web; authorised redirect URI `https://<project>.supabase.co/auth/v1/callback`).
   - Providers > enable **Email** (email/password login; decide whether "Confirm email" is on).
   - Providers > enable **GitHub** (login, and the token used for private repos; callback `https://<project>.supabase.co/auth/v1/callback`) and turn on **Allow manual linking**.
   - URL Configuration: Site URL `http://localhost:3000`, redirect URL `http://localhost:3000/auth/callback`.
4. `cd backend && npm i && npm run dev` (port 4000), `cd frontend && npm i && npm run dev` (port 3000).

CLI without a database: `cd backend && npx tsx --env-file=../.env src/cli.ts https://example.com --probe --explain`

## Tests

`cd backend && npm test`

## Rules

Add a rule to a YAML file in `backend/rules/`. Existing check types are listed in `backend/src/rules.ts`.
The score is the weighted share of passed rules (severity factor: low 0.5, medium 1, high 1.5, critical 2). The LLM never scores.

## Deploy to Vercel

This repo deploys as two Vercel projects (one repo, separate root directories). Never deploy `demo-target`.

Live: frontend https://cyberhackathon.vercel.app · API https://cyberhackathon-api.vercel.app. Both projects track `main`.

| Project | Root directory | Framework |
| --- | --- | --- |
| frontend | `frontend` | Next.js |
| api | `backend` | Other / Vercel Functions |

Frontend env: `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY`, `NEXT_PUBLIC_API_URL` (the API project URL).

API env: `SUPABASE_URL`, `SUPABASE_SECRET_KEY`, `GROQ_API_KEY`, `GROQ_LLM_MODEL`, `NVIDIA_NIM_API_KEY`,
`NVIDIA_NIM_LLM_MODEL`, `FRONTEND_ORIGIN` (the frontend URL). `QUEUE_DATABASE_URL` is not needed on Vercel:
`backend/api/index.ts` runs the scan in the function and keeps it alive with `waitUntil`.

Vercel Functions do not include `git`, `semgrep`, `trivy`, `gitleaks` or Python, so repo-tool findings and PDF policy
extraction are skipped there. Use the Docker worker locally for those.

After the first deploy, set Supabase Auth > URL Configuration to the frontend URL (Site URL and
`https://<frontend>/auth/callback`).

## Known limits

- HTML is parsed with regexes, so JavaScript-rendered content is not seen.
- Rate limit (1 scan per domain per 10 min) is in memory.
- The GitHub token is kept in the browser's localStorage and sent per request. For repo scans it is also put in the queue job so the worker can read private repos. The job row is deleted 60 seconds after the scan finishes (1 hour if never picked up). It is never written to the scans or findings tables.
