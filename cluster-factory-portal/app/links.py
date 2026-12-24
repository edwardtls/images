"""Reviewed browser destinations. Keep service APIs and decoys out of the directory."""

# Each row contains the label, the apps subdomain and path, and a short description.
GROUPS = (
    ("Infrastructure & delivery", (
        ("Argo CD", "argo", "Deployments and GitOps sync"),
        ("Proxmox", "proxmox", "Nodes, virtual machines and consoles"),
        ("Traefik", "traefik/dashboard/", "Ingress routers, services and middleware"),
        ("Forgejo", "git", "Repositories and pull requests"),
        ("Harbor", "harbor", "Container images and scans"),
        ("Keycloak Admin", "kc-local/admin/", "Realms, clients and groups"),
        ("Vault", "vault/ui/", "Secrets, policies and PKI"),
        ("Keycloak account", "kc/realms/d00s-internal/account/", "Sign-in methods and sessions"),
    )),
    ("Monitoring & alerts", (
        ("Grafana", "grafana", "Dashboards and data sources"),
        ("Prometheus", "prometheus", "Metric queries and scrape targets"),
        ("Alertmanager", "alertmanager", "Active alerts and silences"),
        ("Traefik metrics", "grafana/d/n5bu_kv45/traefik", "Request rates, latency and errors"),
        ("Log delivery", "grafana/d/d00s-log-delivery/log-delivery", "Loki ingestion by host"),
        ("Atlantis firewall", "grafana/d/atlantis-firewall/atlantis-firewall-security", "Traffic and dropped packets"),
        ("UniFi network", "grafana/d/9WaGWZaZk/unifi-network-sites", "Site traffic and connected clients"),
        ("Proxmox metrics", "grafana/d/Dp7Cd57Zza/proxmox", "Host and guest resource usage"),
        ("Ceph NVMe", "grafana/d/d00s-ceph-osd-nvme/ceph", "Drive temperatures by storage node"),
    )),
    ("Storage & downloads", (
        ("Atlanta", "atlanta", "ASUSTOR NAS administration"),
        ("qBittorrent", "qbittorrent", "Downloads, transfers and seeding"),
        ("Prowlarr", "prowlarr", "Search and manage indexers"),
    )),
    ("Applications", (
        ("Chat", "chat", "Open the chat workspace"),
        ("Kingshot console", "console", "Drone controls and status"),
        ("Kingshot Redeemer", "kingshot-redeemer", "Gift code redemption"),
        ("Kingshot events", "events-kingshot/events/", "Event calendar"),
        ("Kingshot planner", "planner", "Plan activities and upgrades"),
        ("Kingdom vs. Kingdom", "kvk", "KvK planning and tracking"),
    )),
)
