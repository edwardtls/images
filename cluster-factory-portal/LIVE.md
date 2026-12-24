# Factory live operations

## Site assessment and rollout order

| Area | Current interaction | Next step |
| --- | --- | --- |
| Job detail, builds and deletion | Owner or admin checked EventSource with stage, log batches and final result. Kubernetes is authoritative. | Keep log downloads as HTTP. Measure Kubernetes reads before expanding to list pages. |
| Patch fleet and host detail | Jinja, Fetch, History, JSON action receipts, PostgreSQL notifications | Validate live updates on policy, check, claim, failure and completion. |
| Vulnerabilities | JSON report with in-place drilldown, browser history and import notifications | Keep the status endpoint and generation cache. |
| Edge defence and MCP | Security-scoped notifications on collector commit, admin-only MCP reads and unread indicator | Keep the five-minute collector schedule independent of browser activity. |
| Cluster list, build wizard and how-to | Owner-filtered SSE and admin Proxmox capacity. Build form stays mounted. | Snapshot shared per worker for ten seconds. No reconciliation on refresh. |
| Cluster detail, TTL, delete and bulk delete | In-page confirmation, JSON queue receipt, per-profile lease, no automatic retries | Verify final status in the job log. |
| Certificates, software inventory | ConfigMap revision checks for certificates, PostgreSQL notifications on software snapshot commit | Preserve filters and selected historical snapshots. |
| Home network, routing, PS5 | PS5 uses Fetch and history. Routing uses forms. | Preserve device validation and confirmation. Convert routing actions separately. |
| Admin, AI, contact | Server-rendered forms | Provide inline errors and receipts while keeping CSRF, audit and role checks. |
| Overview, links, documentation | Read-only pages and local search | Ordinary links are sufficient. |
| Login, signup, pending, OIDC callback and logout | Session transitions and redirects | Keep full navigation. |
| Interactive consoles | No bidirectional terminal in Factory | Keep existing console access separate. No new WebSocket endpoint needed for read-only logs. |

## Operations

Patch, vulnerability, certificate and software streams require a Factory administrator. Edge requires security access. MCP data requires admin access. Cluster streams require the cluster capability and filter by owner. The worker and security collector issue transactional PostgreSQL NOTIFY on factory_patches, factory_vulnerabilities, factory_edge and factory_software. One lazy LISTEN connection per active portal process fans out opaque revisions. No report, SQL payload or user ID is forwarded. Each new subscription or changed revision fetches the latest authorized snapshot. Reconnects use Last-Event-ID. A different replica or listener restart generates a new revision. Intermediate states can coalesce. Consult the ledger for history.

Keep Gunicorn at 12 or more threads per worker with the current limits of four job and four report streams. Excess clients retry. SSE renews after about two minutes for authorization. Hidden report tabs disconnect. If events fail, report views check every minute. Keep ingress response buffering off and allow the 12-second heartbeat. No sticky sessions, new schema or additional broker required. PostgreSQL must provide session connections for LISTEN.

Check the Live badge, the browser EventStream tab and the authorized snapshot request after a change. For failures check portal logs for listener disconnects, collector completion, PostgreSQL connection headroom and the ingress timeout. A 401 needs sign-in, a 403 needs the correct role. Revert portal and collector image pins together to restore polling. No migration to undo.

Kubernetes sources use existing read permissions. While visible, each cluster stream checks its authorized snapshot every 12 seconds. One process shares the reads across subscribers. The certificate revision is cached for 55 seconds. Infrastructure metrics follow the observer schedule. Changing a filter, opening evidence or editing a lifetime can defer an update. A queued receipt confirms submission only. If a submission loses its response, check the operation list before retrying.
