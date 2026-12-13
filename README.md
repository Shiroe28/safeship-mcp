<p align="center">
  <img src="assets/banner.svg" alt="safeship-mcp: catch security mistakes before you deploy" width="100%">
</p>

<p align="center">
  <img alt="Node >= 20" src="https://img.shields.io/badge/node-%3E%3D20-339933?logo=node.js&logoColor=white">
  <img alt="MCP v2" src="https://img.shields.io/badge/MCP-v2%20stdio-6E56CF">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white">
  <img alt="14 rules" src="https://img.shields.io/badge/rules-14-059669">
  <img alt="100% local" src="https://img.shields.io/badge/network-none-0f172a">
  <img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue">
</p>

<p align="center">
  <b>A local MCP server that gives your AI assistant a pre-deploy security audit.</b><br>
  It finds leaked secrets, unauthenticated routes, missing Supabase RLS, unsafe CORS and tracked <code>.env</code> files,<br>
  and tells your assistant exactly how to fix each one.
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-how-to-use">How to use</a> ·
  <a href="#-how-it-works">How it works</a> ·
  <a href="#-rules">Rules</a> ·
  <a href="#-suppressing-findings">Suppressing</a> ·
  <a href="#-development">Development</a>
</p>

---

## ✨ Why safeship

| 🔒 Private by design | ⚡ Fast | 🤖 Made for AI assistants |
| --- | --- | --- |
| Runs on your machine and is read-only. No network calls, no telemetry, and your code never leaves your laptop. | Regex rules for SQL, Python and env files, plus Babel AST rules for JS/TS. No build or type-check of your project needed. | Reports stay under ~800 tokens, are sorted by severity, and give a concrete fix for every finding, so the assistant can act right away. |

<p align="center">
  <img src="assets/report.svg" alt="Example audit report" width="820">
</p>

## 🚀 Quick start

```bash
git clone https://github.com/Shiroe28/safeship-mcp.git
cd safeship-mcp
npm install && npm run build
claude mcp add safeship -- node "$(pwd)/dist/index.js"
```

Then open your project in Claude Code and ask:

> **Audit this project with safeship before I deploy.**

## 📖 How to use

### Step 1: Install

You need **Node.js 20 or later** and git.

```bash
git clone https://github.com/Shiroe28/safeship-mcp.git
cd safeship-mcp
npm install
npm run build
```

This produces `dist/index.js`, the server your AI client will launch. Copy its absolute path; you need it in step 2.

### Step 2: Connect it to your AI client

<details open>
<summary><b>Claude Code</b></summary>

```bash
claude mcp add safeship -- node /absolute/path/to/safeship-mcp/dist/index.js
```

Check that it's connected with `claude mcp list` (or `/mcp` inside a session).
</details>

<details>
<summary><b>Claude Desktop</b></summary>

Edit `claude_desktop_config.json` (Settings → Developer → Edit Config):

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

Restart Claude Desktop.
</details>

<details>
<summary><b>Cursor / Windsurf / VS Code (any MCP client)</b></summary>

Add the same block to the client's MCP config (for example `.cursor/mcp.json` or `.vscode/mcp.json`):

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
</details>

> 💡 **Windows:** use forward slashes or escaped backslashes in JSON, e.g. `"C:/Users/you/safeship-mcp/dist/index.js"`.

### Step 3: Run an audit

Pick whichever is easiest:

| Option | What to type |
| --- | --- |
| 💬 Just ask | `Audit this project with safeship before I deploy.` |
| 🎯 Specific folder | `Run safeship audit_project on /path/to/my-app with minSeverity high.` |
| ⚡ Built-in prompt | `/mcp__safeship__pre_deploy_check` in Claude Code. It audits, fixes every CRIT/HIGH finding and re-runs until the verdict clears. |
| 📋 See all checks | `List the safeship rules.` |

`audit_project` accepts:

| Argument | Default | Description |
| --- | --- | --- |
| `path` | server working directory | Absolute path to the project root |
| `minSeverity` | `low` | Lowest severity to report: `critical`, `high`, `medium` or `low` |
| `maxFindings` | `25` | How many findings to list (1-100) |

### Step 4: Read the verdict

| Verdict | Meaning | What to do |
| --- | --- | --- |
| 🔴 `BLOCK DEPLOY` | At least one **critical** or **high** finding | Fix them before shipping |
| 🟡 `REVIEW` | Only **medium** / **low** findings | Review; usually fine to ship |
| 🟢 `PASS` | Nothing found | Ship it 🚢 |

Each finding reads `[SEVERITY] file:line rule-id: what's wrong. Fix: how to fix it.`

### Step 5: Fix and re-run

Ask your assistant to *"fix every CRIT and HIGH finding and re-run safeship"*. It has the file, line and fix for each one, so the loop usually takes a single pass.

### Step 6: Handle false positives

If a finding is intentional, add a reviewed suppression instead of ignoring the whole report (see [Suppressing findings](#-suppressing-findings)):

```ts
// safeship-ignore nextjs/dangerous-html -- sanitized at build time
<div dangerouslySetInnerHTML={{ __html: trusted }} />
```

## 🧠 How it works

```mermaid
flowchart LR
    A["🤖 AI assistant"] -- "audit_project (JSON-RPC over stdio)" --> B["safeship-mcp"]
    B --> C["📂 Scanner<br/>tinyglobby + .safeshipignore"]
    C --> D["🔑 Secrets & .env rules"]
    C --> E["⚛️ Next.js AST rules<br/>@babel/parser"]
    C --> F["🗄️ Supabase SQL rules"]
    C --> G["🐍 FastAPI / Python rules"]
    D & E & F & G --> H["🧹 Inline ignores<br/>dedupe + sort"]
    H --> I["📝 Report under 800 tokens"]
    I --> A
```

- **Read-only:** the server only reads files. It never writes, executes your code or opens a network connection.
- **Scanned:** `.ts .tsx .js .jsx .mjs .cjs .py .sql` and `.env*` files.
- **Skipped:** `node_modules`, `.next`, `.git`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `.turbo`, `coverage`, `out`, files over 1 MB.
- **Git-aware:** if the project is a git repo, safeship checks which `.env` files are actually committed.

## 🛡️ Rules

<details open>
<summary><b>🔑 Secrets & environment</b></summary>

| Rule | Severity | Detects |
| --- | --- | --- |
| `secrets/hardcoded-key` | 🔴 critical / 🟠 high | AWS, Stripe, GitHub, Slack, Google, OpenAI/Anthropic keys, PEM private keys, Supabase `service_role` JWTs, high-entropy secret assignments |
| `secrets/public-env-secret` | 🔴 critical | Secrets behind browser prefixes: `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_` |
| `secrets/env-tracked` | 🔴 critical | `.env` files committed to git (`.env.example` is fine) |
| `secrets/env-example-drift` | 🟢 low / 🟠 high | Keys in `.env` missing from `.env.example`; real-looking values in the template |
</details>

<details open>
<summary><b>⚛️ Next.js</b> (AST-based)</summary>

| Rule | Severity | Detects |
| --- | --- | --- |
| `nextjs/client-secret-env` | 🔴 critical / 🟡 medium | `"use client"` files reading non-`NEXT_PUBLIC_` `process.env` vars |
| `nextjs/unauthenticated-route` | 🟠 high | `app/**/route.ts` POST/PUT/PATCH/DELETE without an auth, session or signature check |
| `nextjs/unauthenticated-server-action` | 🟠 high / 🟡 medium | `"use server"` actions without an auth check (high when they write data) |
| `nextjs/dangerous-html` | 🟠 high | `dangerouslySetInnerHTML` with dynamic, unsanitized content |
</details>

<details open>
<summary><b>🗄️ Supabase</b></summary>

| Rule | Severity | Detects |
| --- | --- | --- |
| `supabase/rls-missing` | 🔴 critical | `public` tables without `ENABLE ROW LEVEL SECURITY`, or RLS explicitly disabled |
| `supabase/permissive-policy` | 🟠 high | Write policies using `USING (true)` / `WITH CHECK (true)` |
| `supabase/service-role-client` | 🔴 critical | `service_role` referenced from components, hooks, pages or `"use client"` files |
</details>

<details open>
<summary><b>🐍 Python / FastAPI</b></summary>

| Rule | Severity | Detects |
| --- | --- | --- |
| `fastapi/cors-wildcard-credentials` | 🟠 high | `CORSMiddleware` with `allow_origins=["*"]` and `allow_credentials=True` |
| `python/shell-injection` | 🟠 high | `subprocess.*(..., shell=True)`, `os.system`, `os.popen` |
| `python/eval-exec` | 🟠 high | `eval()` / `exec()` on non-literal input |
</details>

## 🙈 Suppressing findings

**Inline:** put the comment on the flagged line or the line above it. Add rule ids to narrow it; without ids it suppresses every rule on that line.

| Language | Syntax |
| --- | --- |
| JS / TS | `// safeship-ignore nextjs/dangerous-html -- reason` |
| JSX | `{/* safeship-ignore nextjs/dangerous-html */}` |
| Python | `# safeship-ignore python/eval-exec -- reason` |
| SQL | `-- safeship-ignore supabase/rls-missing -- reason` |
| Whole file | `safeship-ignore-file` in the first five lines |

**Project-wide:** add a `.safeshipignore` file at the project root:

```text
# paths (gitignore-style globs)
legacy/
scripts/*.gen.ts

# disable a rule project-wide
rule:secrets/env-example-drift
```

Suppressed findings are still counted in the report header, so nothing disappears silently.

## 🛠️ Development

```bash
npm run build       # tsc -> dist/
npm test            # build + fixture tests (Node >= 22.18 to run the .ts test file)
npm run qa          # QA gate: no console.log in src, build, shebang, stdio JSON-RPC + tools/call smoke test, tests
npm run git-check   # branch / remote / co-author gate
```

- All diagnostics go to **stderr**, because stdout is reserved for JSON-RPC. `npm run qa` fails on any `console.log` in `src/`.
- `tests/fixtures/vulnerable` must trigger every rule; `tests/fixtures/clean` must produce zero findings.
- Tests copy each fixture into a temporary git repo so git-tracking rules behave as in real projects. Provider-format keys are generated at runtime, so no secret-shaped strings are committed.

### Branching

```mermaid
gitGraph
    commit id: "main (empty root)"
    branch dev
    commit id: "scaffold"
    branch feat/rule-engine
    commit id: "rules"
    checkout dev
    merge feat/rule-engine id: "PR #1"
    branch staging
    checkout dev
    branch feat/ast-rules
    commit id: "AST rules"
    checkout dev
    merge feat/ast-rules id: "PR #2"
    checkout staging
    merge dev id: "PR #4"
    checkout main
    merge staging id: "v1.0.0" tag: "v1.0.0"
```

| Branch | Purpose |
| --- | --- |
| `main` | Released code only. Changes arrive by PR from `staging`. Default branch. |
| `staging` | Pre-release stabilization. Changes arrive by PR from `dev`. |
| `dev` | Integration. Changes arrive by PR from `feat/*`. |
| `feat/*` | One branch per task, each tracked by a GitHub issue. |

Every commit ends with the `Co-authored-by` trailer, and `npm run git-check` enforces it.

## ⚠️ Limitations

These are static heuristics, not a substitute for a security review. Auth detection looks for recognizable calls such as `auth()`, `getUser()`, `verify*()` and signature headers. A route protected only by a custom-named helper or by `middleware.ts` may need an inline ignore.

## 📄 License

[MIT](LICENSE)
