# safeship-mcp

A local static-analysis [MCP](https://modelcontextprotocol.io) server that audits full-stack codebases for security and configuration mistakes **before you deploy**. It covers Next.js, Supabase, Python/FastAPI and `.env` hygiene.

- **Local and read-only:** no network calls, no telemetry, and no code leaves your machine.
- **Fast:** regex rules for SQL, Python and env files, and Babel AST rules for JS/TS. No project compilation needed.
- **Built for LLMs:** reports are compact (under ~800 tokens), sorted by severity, and every finding carries a concrete fix.

## Install

Requires Node.js 20 or later.

```bash
git clone https://github.com/Shiroe28/safeship-mcp.git
cd safeship-mcp
npm install && npm run build
```

### Claude Code

```bash
claude mcp add safeship -- node /absolute/path/to/safeship-mcp/dist/index.js
```

### Claude Desktop / Cursor / any MCP client

```json
{
  "mcpServers": {
    "safeship": {
      "command": "node",
      "args": ["/absolute/path/to/safeship-mcp/dist/index.js"]
    }
  }
}
```

## Tools and prompts

| Name | Type | Description |
| --- | --- | --- |
| `audit_project` | tool | Audits a directory. Args: `path` (default: server cwd), `minSeverity` (`critical`/`high`/`medium`/`low`), `maxFindings` (1-100, default 25). |
| `list_rules` | tool | Lists every rule id, severity and description. |
| `pre_deploy_check` | prompt | Asks the model to run the audit, fix every CRIT/HIGH finding and re-run until it passes. |

Example output:

```text
safeship audit: BLOCK DEPLOY
10 files, 296ms | critical 5, high 9, medium 0, low 1
- [CRIT] .env secrets/env-tracked: .env is tracked by git, so every secret in it is in the repo history. Fix: git rm --cached .env, ...
- [CRIT] supabase/migrations/001_init.sql:1 supabase/rls-missing: Table "profiles" has no ENABLE ROW LEVEL SECURITY; ... Fix: Add "alter table public.profiles enable row level security;" plus explicit policies.
- [HIGH] app/api/posts/route.ts:7 nextjs/unauthenticated-route: POST handler performs no auth, session or signature check; ...
```

The verdict is `BLOCK DEPLOY` if any critical/high finding exists, `REVIEW` for medium/low only, and `PASS` otherwise.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `secrets/hardcoded-key` | critical/high | AWS, Stripe, GitHub, Slack, Google, OpenAI/Anthropic keys, PEM private keys, Supabase `service_role` JWTs, high-entropy secret assignments |
| `secrets/public-env-secret` | critical | Secrets behind browser prefixes: `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_` |
| `secrets/env-tracked` | critical | `.env` files committed to git (`.env.example` is fine) |
| `secrets/env-example-drift` | low/high | Keys in `.env` missing from `.env.example`; real-looking values in the template |
| `nextjs/client-secret-env` | critical/medium | `"use client"` files reading non-`NEXT_PUBLIC_` `process.env` vars |
| `nextjs/unauthenticated-route` | high | `app/**/route.ts` POST/PUT/PATCH/DELETE without an auth, session or signature check |
| `nextjs/unauthenticated-server-action` | high/medium | `"use server"` actions without an auth check (high when they write data) |
| `nextjs/dangerous-html` | high | `dangerouslySetInnerHTML` with dynamic, unsanitized content |
| `supabase/rls-missing` | critical | `public` tables without `ENABLE ROW LEVEL SECURITY`, or RLS explicitly disabled |
| `supabase/permissive-policy` | high | Write policies using `USING (true)` / `WITH CHECK (true)` |
| `supabase/service-role-client` | critical | `service_role` referenced from components, hooks, pages or `"use client"` files |
| `fastapi/cors-wildcard-credentials` | high | `CORSMiddleware` with `allow_origins=["*"]` and `allow_credentials=True` |
| `python/shell-injection` | high | `subprocess.*(..., shell=True)`, `os.system`, `os.popen` |
| `python/eval-exec` | high | `eval()` / `exec()` on non-literal input |

Scanned: `.ts .tsx .js .jsx .mjs .cjs .py .sql` and `.env*` files. Skipped: `node_modules`, `.next`, `.git`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `.turbo`, `coverage`, `out`.

## Suppressing findings

**Inline:** put the comment on the flagged line or the line above it. Add rule ids to narrow it; without ids it suppresses every rule on that line.

```ts
// safeship-ignore nextjs/dangerous-html -- sanitized at build time
<div dangerouslySetInnerHTML={{ __html: trusted }} />
```

Python uses `# safeship-ignore ...`, SQL uses `-- safeship-ignore ...`, JSX uses `{/* safeship-ignore ... */}`. Put `safeship-ignore-file` in the first five lines of a file to skip the whole file.

**`.safeshipignore`** at the project root:

```text
# paths (gitignore-style globs)
legacy/
scripts/*.gen.ts

# disable a rule project-wide
rule:secrets/env-example-drift
```

Suppressed findings are counted in the report header so they stay visible.

## Development

```bash
npm run build   # tsc -> dist/
npm test        # build + fixture tests (node --test; Node >= 22.18 for TS test files)
npm run qa      # QA gate: no console.log in src, build, shebang, stdio JSON-RPC smoke test, tests
npm run git-check  # branch / remote / co-author gate
```

All diagnostics go to **stderr**, because stdout is reserved for JSON-RPC. `npm run qa` fails on any `console.log` in `src/`.

Fixtures live in `tests/fixtures/vulnerable` (every rule must fire) and `tests/fixtures/clean` (zero findings allowed). Tests copy each fixture into a temporary git repo so git-tracking rules behave as they do in real projects. Provider-format keys are built at runtime, so no secret-shaped strings are committed.

### Branching

- `main`: a single empty commit (the GitHub default branch) until the v1.0.0 release.
- `dev`: integration branch. Every change arrives through a PR from `feat/*`.
- `staging`: pre-release stabilization, cut from `dev`.

## Limitations

These are static heuristics, not a substitute for a security review. Auth detection looks for recognizable calls such as `auth()`, `getUser()`, `verify*()` and signature headers. A route protected only by a custom-named helper or by `middleware.ts` may need an inline ignore.

## License

MIT
