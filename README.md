# vapt-scoper

Local-first **application inventory and VAPT scoping tool** for a corporate
security team that is responsible for 30+ web applications. Register an app by
URL, import evidence from approved user journeys and internal documentation,
and generate a report bundle that explains what the app does, how data flows
through it, and what still needs coverage before a human-led VAPT engagement.

Everything runs on `localhost`. No API keys, no telemetry. The only outbound
traffic is the site crawl you start yourself (see below). Analysis is deterministic: the same evidence snapshot always
produces the same report.

## What it produces per app + environment

| Artifact | Contents |
|---|---|
| `report.md` | Executive brief, business workflows, site & DOM inventory, frontend assets, endpoint catalog, technology stack, backend components & integrations, trust boundaries, evidence gaps, provenance |
| `data-flow.mmd` | Mermaid diagram: actors, screens, endpoints, components, trust boundaries; inferred flows drawn dashed |
| `endpoints.csv` | Method, origin, normalized path/template, business purpose, status codes, linked screens/journeys/roles, evidence refs (formula-safe) |
| `vapt-handoff.md` | Approved scope, role × workflow coverage matrix, sensitive operations, missing evidence, questions for the testing team |
| `changes.md` | Diff vs the previous baseline; endpoints absent from new evidence are explicitly **not** claimed as removed |

## Quickstart (fresh local setup)

```bash
cd vapt-scoper
python3 -m venv .venv                 # Python 3.12+ (developed on 3.15)
.venv/bin/pip install -r requirements.txt

# load synthetic demo fixtures into a fresh DB and generate both baselines
.venv/bin/python -m vaptscoper demo

# start the UI (binds 127.0.0.1 only)
.venv/bin/python -m vaptscoper --db data/demo.db serve
# open http://127.0.0.1:8000
```

The demo loads a synthetic expense-approval app (`ExpenseFlow`) with
submitter, manager and finance_admin journeys — claim submission, manager
approval/rejection, and reimbursement export — including an OpenAPI spec with
parameterized routes, DOM snapshots, and owner notes that identify an internal
service, data stores, and a payroll SFTP trust boundary. It then simulates a
second evidence wave (a newly observed `escalate` operation and updated owner
notes) and generates a second baseline with `changes.md`.

Demo report output: `data/reports/<app-id>/v1/` and `.../v2/`.

## Mapping a site

Only map applications you are authorised to assess.

Tick *Map the site now* when registering, press **Crawl site & generate report**
on the app page, or run `python -m vaptscoper crawl --app <id>`. It runs in the
background with a progress page. For each page the tool records:

- **which APIs it calls and when** (on load, on scroll, after a click, after a form
  submit, or during your recorded session), with request and response *field names*;
- **the technology stack** from response headers, cookie names, JavaScript globals,
  page markup and loaded scripts;
- **backend servers and infrastructure**: DNS, CNAMEs, hosting/CDN, TLS certificates,
  security headers;
- **API routes named inside the site's JavaScript**, flagged when they never fired,
  plus publicly readable source maps and well-known API-doc files (content checked,
  so a catch-all page is not reported as a finding);
- page titles, descriptions and headings (public pages only), and every first-party
  and backend API grouped by purpose, with trackers and static files separated out.

Coverage: links, `sitemap.xml` and the paths in `robots.txt` (which is ignored unless
you pass `--respect-robots`), up to 1,000 pages. A few pages of each kind (same URL
shape) are also clicked through; only buttons, tabs and menus whose label is not
destructive.

**Logged-in pages.** Run `python -m vaptscoper record --app <id>`, log in by hand in
the window that opens (OTP and MFA work), use the app, then press Enter. Your journey
is imported, and the session is saved to `data/sessions/<id>.json` (owner-only, it is
a credential: delete it with `record --clear`). Then crawl with `--logged-in`. No
password is stored, and page text is not kept for logged-in pages.

**Forms.** `--submit-forms` fills forms with dummy data and submits them, to see what the
backend does. It skips login, password, OTP, payment, delete and upload forms. It can
create real records, so on a *production* app it also needs `--confirm-production`.

JavaScript is executed in your installed Chrome (or `playwright install chromium`).

Crawls and AI reports run as separate processes: a web-server restart does not stop
them, and a crawl saves what it has found every 100 pages.

**Repeat crawls and change tracking.** `python -m vaptscoper watch --app <id> --every 7d`
re-crawls on a schedule (run it in tmux or launchd). Each run is a new report version, and
`changes.md` plus the "What changed" section of the HTML report list new and not-seen
pages, APIs, hosts, technologies, third-party services, exposed files and security
headers. Not seen is never reported as removed: a different crawl can miss things.

**Outputs.** `report.html` (one self-contained, readable page with a diagram), `report.md`,
`endpoints.csv`, `vapt-handoff.md`, `data-flow.mmd`, `changes.md`, and
`openapi-observed.json`, an OpenAPI document rebuilt from the observed calls (paths,
status codes and field names only; types and auth are unknown).

## AI report and flow analysis

On a report page press **Write AI report & analyse site flow**, or run
`python -m vaptscoper ai --app <id>`. Two agents run on a local
[Ollama](https://ollama.com) model (`qwen3:14b`; override with
`VAPT_AI_MODEL`): one works out the user journeys, the other writes
`ai-report.md`. Journey steps cite crawled pages and API calls; anything
without evidence is labelled as assumed, each flow is rated well/partly/weakly
supported, and any page or hostname the AI mentions that the crawl never saw is
listed as "not found in the evidence". No data leaves your machine.

## CLI

```bash
PY=.venv/bin/python
$PY -m vaptscoper register --name ExpenseFlow \
    --url https://expenses.internal.example.com --env staging \
    --owner "Finance Engineering" --roles "submitter,manager,finance_admin" \
    --scope-note "In scope: web+API. Out of scope: vendor SFTP."
$PY -m vaptscoper list

# import: first run prints a preview (counts, warnings, hosts); re-run with --yes
$PY -m vaptscoper import --app <id> --file journey.har \
    --journey "approve claim" --role manager
$PY -m vaptscoper import --app <id> --file journey.har --yes \
    --first-party-host assets.example.com
$PY -m vaptscoper import --app <id> --file screen.html --kind dom \
    --screen-url https://app.example.com/claims/new
$PY -m vaptscoper import --app <id> --file openapi.yaml --kind openapi
$PY -m vaptscoper import --app <id> --file owner-notes.yaml --kind notes

$PY -m vaptscoper report --app <id>          # writes data/reports/<id>/vN/
$PY -m vaptscoper compare --app <id> --base 1 --head 2
$PY -m vaptscoper delete --app <id>          # removes evidence + reports
$PY -m vaptscoper demo                       # synthetic end-to-end run
```

## Web UI flow

1. **Register an app** — `/apps/new` (name, canonical URL, environment, owner, roles, scope note).
2. **Import evidence** — upload HAR / DOM snapshot / OpenAPI / owner notes with journey, role, capture-time and source labels. The preview shows counts, warnings and the hosts in the capture; tick any additional in-scope first-party hosts, then confirm.
3. **Explore** — the app page shows routes, endpoints (with match status and evidence refs), workflows and their sources, assets, technology indicators, components, trust boundaries, and gaps. Works live before any report exists.
4. **Generate & download** — one click creates a versioned bundle (zip).
5. **Compare** — pick two versions (defaults to latest pair) to see `changes.md`.

The portfolio page filters by owner, environment, and whether a baseline
report exists. Staging and production are separate records keyed by
`(canonical_url, environment)`.

## Evidence formats

- **HAR 1.2** from recorded browser journeys.
- **Saved HTML / DOM snapshots** (requires a `screen_url` label).
- **OpenAPI 3.x** in JSON or YAML. Local `$ref` only; external refs are
  skipped with a warning. `example`/`default` values are stripped.
- **Owner notes** (YAML/JSON) — the validated format is best seen in
  `fixtures/expenseflow/notes/owner-notes.yaml`: `roles`, `workflows`
  (actor, entry, ordered steps with `endpoint`/`screen`/`data_exchange`,
  `business_rules`, `components`), `backend` (`services` / `datastores` /
  `queues` / `integrations`), `trust_boundaries`, `data_classifications`,
  `sensitive_operations`, `scope_note`, `route_templates`.

Duplicate files (same SHA-256 per app) are reported as *already processed*
and change nothing. A re-recorded journey (same kind + journey + role)
supersedes its earlier capture in analysis; updated owner notes replace the
previous notes document. OpenAPI documents accumulate, and where two specs
document the same operation shape, the newest spec wins (that is not treated
as ambiguity — ambiguity *within* one document is flagged for review).

## Provenance model

Every material claim is labelled `observed` (from a capture), `documented`
(owner notes / OpenAPI), or `inferred` (derived, always labelled), and carries
a stable source reference: `capture:<id>` with HAR entry indexes, an OpenAPI
operation, or a workflow step. Observed journey roles are **never** reported
as authorization rules.

## Security model (what is stored, what is not)

The tool treats all imports as untrusted input:

- Size/structure caps (10 MB per file, 5000 HAR entries, 200k DOM nodes,
  2000 OpenAPI operations, bounded `$ref` resolution). YAML is parsed with
  `safe_load`; Python object tags are rejected.
- HAR: field allowlist only — method, URL, status, MIME type, page titles.
  Request/response bodies, headers, cookies, post data, query **values** and
  URL fragments are discarded before persistence. Query parameter *names*
  are kept (e.g. `scope`).
- HTML: parsed inertly with `html.parser`. Only structure is kept — forms
  (method, normalized action, field names/types), links, asset URLs, the
  document title, generator meta. Form values, textarea contents, inline
  scripts and page text are excluded.
- OpenAPI: parameter names retained; all `example`/`examples`/`default`
  values stripped.
- Paths are normalized with conservative identifier patterns (numeric, UUID,
  ObjectId, hex hashes, long opaque tokens) and configured `route_templates`.
  Id-*looking* segments that match nothing are rewritten to `{id?}` and
  **flagged for analyst review**, not silently treated as identifiers.
- All imported strings are HTML-escaped in the UI (Jinja autoescape),
  Markdown-escaped in tables, and spreadsheet-formula-escaped in CSV exports
  (`=`, `+`, `-`, `@` prefixes neutralized).
- Original capture files stay under the analyst's control — only sanitized
  derived evidence plus a SHA-256 is stored in the SQLite database.
- The dev server binds `127.0.0.1` by default.

The test suite includes synthetic fixtures with intentionally sensitive values
(bearer tokens, session cookies, bank account numbers, SSN-like strings,
injected `<script>`/event-handler markup) and asserts none of them appear in
the database, the UI, or any exported artifact.

**Deleting data:** `vaptscoper delete --app <id>` (or the Delete button)
removes the app row and cascades to captures, evidence, review flags and
report versions; the report directory `data/reports/<id>/` is removed too.
Staged upload temp files under `data/uploads/` are deleted after each import.

## Design decisions

- **Python 3.12+, FastAPI, SQLite (stdlib `sqlite3`), Jinja2 server-rendered
  HTML, vanilla JS.** Chosen for zero external services and easy auditing.
  (Developed and verified on Python 3.15.2.)
- **Single shared pipeline**: CLI and web UI call the same
  `importers.preview/confirm` and `reports.generate_bundle` functions.
- **Snapshot-per-version reports**: every report version stores the full
  analysis snapshot JSON; artifacts are rendered from it, so any bundle is
  reproducible offline (`render_bundle(snapshot)`), and diffs compare stored
  snapshots, not live state.
- **Cumulative inventory, explicit staleness**: the endpoint catalog is the
  union of everything observed; `changes.md` compares observation status
  between baselines and phrases non-recurrence as *absent from latest
  evidence — not a confirmed removal*.

## Tests

```bash
.venv/bin/python -m pytest tests -q
```

40 tests covering: sanitization (secrets never reach storage/UI/exports),
path normalization and ambiguous-segment review, safe YAML, local-only `$ref`
resolution, idempotent duplicate imports, failed-import state preservation,
endpoint↔OpenAPI matching and ambiguity, journey supersession, report
rendering from partial evidence, baseline diff semantics, CSV formula
escaping, reproducible rendering, the full demo, the CLI, and the UI via
FastAPI's TestClient.

## Limitations

- Purpose/technology inference is deterministic pattern matching, not an LLM;
  inferred labels are marked as such and should be confirmed by the analyst.
- Mermaid diagrams are generated textually and syntax-checked by
  construction, but not rendered in CI; preview them in any Mermaid viewer.
- Single-user/local by design: no authentication on the UI (binds localhost),
  no multi-analyst concurrency controls.
- HAR parsing keeps MIME type metadata, which is useful for asset inventory
  but means a `text/html` response marks its URL as a screen observation.

## Scoping gateway (`--gateway`)

`crawl` and `watch` can send every request through a local proxy (mitmproxy) that
enforces scope and writes an audit log:

    ./vapt crawl --app <id> --gateway --allow-host penpencil.co --rate 5

- **Scope:** the app's host and subdomains, plus each `--allow-host`. Out-of-scope
  hosts follow `--out-of-scope`: `passive` (default, GET/HEAD only so pages still
  render), `block`, or `allow`.
- **Rate limit:** `--rate` requests per second per host. **Budget:** `--max-requests`.
- **Kill switch:** `touch data/gateway/STOP` halts all traffic at once.
- **Audit log:** `data/gateway/audit-<app>-<time>.jsonl`, one line per request
  (method, host, path, query parameter *names*, status, decision, reason). It is
  hash-chained: `./vapt audit` summarises the newest log and reports tampering.
- Blocked hosts are listed after the run with the flag to allow them. Hosts such as
  a separate API domain need `--allow-host` or their POSTs are blocked.
- Not routed through the gateway: the DNS/TLS lookups used for infrastructure profiling.

## Deep scan (`scan`) — active checks, needs authorisation

`scan` sends a small number of non-destructive, authenticated-aware probes to
the endpoints a crawl already found. It always runs through the gateway, and
the gateway's default here is stricter than `crawl`'s: out-of-scope hosts are
**blocked** entirely, not just read-only.

    ./vapt scan --app <id> --confirm-authorized [--confirm-production] [--logged-in]

- Refuses to run at all without `--confirm-authorized`: pass it only when you
  have written authorisation to actively test the target.
- A production app also needs `--confirm-production`, same as `crawl --submit-forms`.
- `--logged-in` sends the saved `record` login's cookies, which lets it also
  check whether a page seen only while logged in is reachable with none at all.
- Checks: unencoded reflection (candidate XSS), a database error after a quote
  (candidate SQL injection), an HTTP verb beyond the one observed being
  accepted, CORS reflecting any origin, an open redirect, missing
  authorisation — plus an offline lead when one endpoint answers for several
  different record IDs (verify by hand whether they belong to different
  accounts).
- Output: `scan-findings.md` / `.json` next to the report. Every item says
  "candidate" or "lead": this is scoping data for a tester, not a verdict.

## Multi-role testing

`record` can save more than one login:

    ./vapt record --app <id> --role admin --journey "log in as admin"
    ./vapt record --app <id> --role viewer --journey "log in as viewer"
    ./vapt sessions --app <id>              # lists what's saved

`crawl --logged-in --role <name>` crawls as that saved login. `scan --logged-in
--role admin --compare-role viewer` re-requests every endpoint only seen under
`admin` using `viewer`'s own session; if it also succeeds, that is a real
cross-role access-control finding (`check: cross_role`), not a guess.

## Finding shape (for the eventual ASM 2 merge)

`scan-findings.json` findings carry: `id` (stable per app+check+evidence),
`source` (`tool:vaptscoper/<check>`), `severity` (`critical|high|medium|low|info`),
`confidence` (`confirmed|candidate|lead` — separate from severity, since an
unconfirmed signal and an observed fact shouldn't share a severity-only scale),
and a structured `target`. See `vulnscan.FINDING_SHAPE` for the full shape.
