# Factory live operations

## Site assessment and rollout order

| Area | Current interaction | Next step |
| --- | --- | --- |
| Job detail, builds and deletion | Owner or admin checked EventSource with stage, log batches and final result. Kubernetes is authoritative. | Keep log downloads as HTTP. Measure Kubernetes reads before expanding to list pages. |
| Patch fleet and host detail | Jinja, Fetch, History, JSON action receipts, PostgreSQL notifications | Validate live updates on policy, check, claim, failure and completion. |
| Vulnerabilities | JSON report with in-place drilldown, browser history and import notifications | Keep the status endpoint and generation cache. |
| Edge defence and MCP | Fetch and History tabs, latest MCP polling, form for ban removal | Add a separate capability-checked event only if ingestion latency warrants it. Preserve confirmations. |
| Cluster list, build wizard and how-to | Server-rendered tabs with browser history, form submissions | Next add owner-filtered lifecycle events from the controller. Never run reconciliation on each event. |
| Cluster detail, TTL, delete and bulk delete | Server forms with redirects | Add JSON queue receipts and idempotency before changing submission behaviour. |
| Certificates, software inventory | Snapshot pages with local controls | Add import notifications when a durable revision exists. |
| Home network, routing, PS5 | PS5 uses Fetch and history. Routing uses forms. | Preserve device validation and confirmation. Convert routing actions separately. |
| Admin, AI, contact | Server-rendered forms | Provide inline errors and receipts while keeping CSRF, audit and role checks. |
| Overview, links, documentation | Read-only pages and local search | Ordinary links are sufficient. |
| Login, signup, pending, OIDC callback and logout | Session transitions and redirects | Keep full navigation. |
| Interactive consoles | No bidirectional terminal in Factory | Keep existing console access separate. No new WebSocket endpoint needed for read-only logs. |

## Operations

Both report streams require a Factory administrator. The worker and security collector issue transactional PostgreSQL NOTIFY on factory_patches and factory_vulnerabilities. One lazy LISTEN connection per active portal process fans out opaque revisions. No report, SQL payload or user ID is forwarded. Each new subscription or changed revision fetches the latest authorized snapshot. Reconnects use Last-Event-ID. A different replica or listener restart generates a new revision. Intermediate states can coalesce. Consult the ledger for history.

Keep Gunicorn at 12 or more threads per worker with the current limits of four job and four report streams. Excess clients retry. SSE renews after about two minutes for authorization. Hidden report tabs disconnect. If events fail, report views check every minute. Keep ingress response buffering off and allow the 12-second heartbeat. No sticky sessions, new schema or additional broker required. PostgreSQL must provide session connections for LISTEN.

Check the Live badge, the browser EventStream tab and the authorized snapshot request after a change. For failures check portal logs for listener disconnects, collector completion, PostgreSQL connection headroom and the ingress timeout. A 401 needs sign-in, a 403 needs the correct role. Revert portal and collector image pins together to restore polling. No migration to undo.
