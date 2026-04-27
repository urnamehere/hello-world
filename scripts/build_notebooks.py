"""Generate the learning-path notebooks under ``notebooks/``.

Run from the repo root:

    python scripts/build_notebooks.py

This keeps notebook content in version-controllable Python source rather
than 20 KB of escaped JSON.
"""

from __future__ import annotations

from pathlib import Path

import nbformat as nbf


REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "notebooks"


def nb(cells: list) -> nbf.NotebookNode:
    n = nbf.v4.new_notebook()
    n.cells = cells
    n.metadata = {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python"},
    }
    return n


def md(src: str):
    return nbf.v4.new_markdown_cell(src)


def code(src: str):
    return nbf.v4.new_code_cell(src)


# --------------------------------------------------------------------------- #
# 00 — setup
# --------------------------------------------------------------------------- #
nb00 = nb([
    md(
        "# 00 — Setup\n\n"
        "Welcome to **azbluekit**, a guided tour of Azure blue-teaming. "
        "These notebooks progress from posture hygiene to threat hunting. "
        "Every cell is safe to run — all data comes from local fixtures.\n\n"
        "## What you need\n\n"
        "```bash\n"
        "pip install -e .[notebooks]\n"
        "```\n\n"
        "You do **not** need an Azure tenant. To switch to live data later, "
        "install the `[live]` extra and swap `build_client(mock=True, ...)` "
        "for `build_client(mock=False, subscription_id=..., tenant_id=...)`."
    ),
    code(
        "from azbluekit.auth import build_client\n"
        "from azbluekit.checks.base import Context\n\n"
        "client = build_client(mock=True, subscription_id='mock-sub')\n"
        "ctx = Context(client=client)\n"
        "print('Loaded', len(client.users()), 'users,',\n"
        "      len(client.storage_accounts()), 'storage accounts,',\n"
        "      len(client.network_security_groups()), 'NSGs.')"
    ),
    md(
        "## The insecure sample tenant\n\n"
        "The fixtures model a small, deliberately-insecure organization "
        "(`contoso.com`). Peek at a user to get oriented:"
    ),
    code(
        "import json\n"
        "print(json.dumps(client.users()[0], indent=2))"
    ),
    md(
        "## Learning path\n\n"
        "1. `01_basic_posture.ipynb` — public storage, wide-open NSGs, stale guests, MFA gaps\n"
        "2. `02_intermediate_identity.ipynb` — Entra role sprawl, PIM, Conditional Access, service principals\n"
        "3. `03_expert_hunting.ipynb` — KQL-style correlation: impossible travel, sprays, consent phishing\n"
        "4. `04_attack_paths.ipynb` — composing findings into end-to-end adversary narratives\n\n"
        "When you want a quick fact-check without opening a notebook, use the CLI:\n\n"
        "```bash\n"
        "azbluekit list --tier basic\n"
        "azbluekit teach BASIC-NET-001\n"
        "azbluekit run --tier all --mock --format json > report.json\n"
        "```"
    ),
])


# --------------------------------------------------------------------------- #
# 01 — basic posture
# --------------------------------------------------------------------------- #
nb01 = nb([
    md(
        "# 01 — Basic posture\n\n"
        "Blue teaming starts with inventory. Before you hunt an attacker you "
        "have to know what's *already* exposed so you can distinguish "
        "\"normal bad\" from \"someone is in the network\". This notebook "
        "walks the basic tier of azbluekit: six checks that map to the most "
        "common initial-access footholds on Azure."
    ),
    code(
        "from azbluekit.auth import build_client\n"
        "from azbluekit.checks import checks_for\n"
        "from azbluekit.checks.base import Context, Tier\n\n"
        "ctx = Context(client=build_client(mock=True, subscription_id='mock-sub'))\n"
        "basic = checks_for(Tier.BASIC)\n"
        "print(f'{len(basic)} checks in the basic tier:')\n"
        "for c in basic:\n"
        "    print(f'  {c.id:15s} {c.title}')"
    ),
    md(
        "## 1. Public storage\n\n"
        "Azure blob containers default to private, but a single "
        "`allowBlobPublicAccess=true` at the account level makes any "
        "container with `publicAccess` set readable anonymously. This is "
        "the single most common data-leak vector on Azure."
    ),
    code(
        "from azbluekit.checks.basic import PublicStorageCheck\n"
        "for f in PublicStorageCheck().run(ctx):\n"
        "    print(f'[{f.severity.value.upper():8s}] {f.resource} — {f.detail}')"
    ),
    md(
        "## 2. Wide-open management ports\n\n"
        "A single NSG rule allowing 22/TCP or 3389/TCP from `*` or "
        "`0.0.0.0/0` is the canonical initial-access door. Shodan indexes "
        "it in minutes; password-spray bots are on it within the hour.\n\n"
        "The check covers eight well-known management ports (SSH, RDP, "
        "MSSQL, MySQL, PostgreSQL, Redis, Mongo, Elasticsearch) and grades "
        "RDP/SSH exposures as **critical**."
    ),
    code(
        "from azbluekit.checks.basic import NsgWideOpenCheck\n"
        "for f in NsgWideOpenCheck().run(ctx):\n"
        "    print(f'[{f.severity.value.upper():8s}] {f.resource}')\n"
        "    print('    ', f.detail)"
    ),
    md(
        "## 3. Identity hygiene\n\n"
        "Two signals that catch >90% of account-takeover in practice:\n\n"
        "- **Stale guests**: external contractors who haven't signed in for 90+ days.\n"
        "- **Missing MFA**: an enabled user with no registered auth method can't satisfy Conditional Access — they're the soft underbelly of the tenant."
    ),
    code(
        "from azbluekit.checks.basic import StaleGuestCheck, MfaRegistrationCheck\n"
        "print('--- stale guests ---')\n"
        "for f in StaleGuestCheck().run(ctx):\n"
        "    print(f'  {f.resource}: {f.detail}')\n"
        "print('--- missing MFA ---')\n"
        "for f in MfaRegistrationCheck().run(ctx):\n"
        "    print(f'  [{f.severity.value}] {f.resource}: {f.detail}')"
    ),
    md(
        "## 4. Everything at once\n\n"
        "Collect the full basic-tier run as a DataFrame so you can slice "
        "by severity or resource group. This is the same shape the CLI "
        "renders but you can pivot/chart/filter it here."
    ),
    code(
        "import pandas as pd\n"
        "rows = [f.to_dict() for c in basic for f in c.run(ctx)]\n"
        "df = pd.DataFrame(rows)\n"
        "df[['severity', 'check_id', 'resource', 'detail']]"
    ),
    code(
        "df.groupby('severity').size().sort_values(ascending=False)"
    ),
    md(
        "## 5. What you learned\n\n"
        "- Where Azure exposes data by default (storage, NSGs, guests).\n"
        "- Why each default is risky — each check's `teaches` attribute is "
        "  a one-paragraph lesson with the MITRE ATT&CK mapping.\n"
        "- How to turn raw SDK output into actionable, scored findings.\n\n"
        "Next: **`02_intermediate_identity.ipynb`** — the control plane a "
        "mature blue team actually manages."
    ),
])


# --------------------------------------------------------------------------- #
# 02 — intermediate identity
# --------------------------------------------------------------------------- #
nb02 = nb([
    md(
        "# 02 — Intermediate: identity & detection plumbing\n\n"
        "The basic tier finds misconfigurations anyone can spot. "
        "Intermediate checks need you to understand Entra ID role design, "
        "Privileged Identity Management (PIM), Conditional Access, service "
        "principals, and the Azure logging pipeline. These are the levers "
        "a real blue team pulls."
    ),
    code(
        "from azbluekit.auth import build_client\n"
        "from azbluekit.checks import checks_for\n"
        "from azbluekit.checks.base import Context, Tier\n\n"
        "ctx = Context(client=build_client(mock=True, subscription_id='mock-sub'))\n"
        "for c in checks_for(Tier.INTERMEDIATE):\n"
        "    print(f'{c.id:15s} {c.title}')"
    ),
    md(
        "## 1. Global Administrator sprawl\n\n"
        "Microsoft recommends **2-4** Global Admins — two for break-glass "
        "availability, not so many that blast radius balloons. Any more "
        "than that and you have shadow admins: people nobody remembers "
        "granting, who never lose access when they change teams.\n\n"
        "In the sample tenant, how many do we have?"
    ),
    code(
        "ga = [u for u in ctx.client.users()\n"
        "      if 'Global Administrator' in (u.get('directory_roles') or [])]\n"
        "for u in ga:\n"
        "    print(f'  {u[\"user_principal_name\"]:40s} last={u.get(\"last_sign_in\")}')"
    ),
    md(
        "## 2. PIM vs permanent\n\n"
        "High-impact roles (`Owner`, `User Access Administrator`) should "
        "be *eligible* via PIM rather than permanently assigned. PIM "
        "activation requires fresh MFA, a justification string, and "
        "optional approval — plus every activation lands in `AuditLogs`.\n\n"
        "Find every permanent tier-0 assignment at subscription scope:"
    ),
    code(
        "from azbluekit.checks.intermediate import PermanentPrivilegedRoleCheck\n"
        "for f in PermanentPrivilegedRoleCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource} → {f.detail}')"
    ),
    md(
        "## 3. Conditional Access coverage\n\n"
        "A tenant with no enforced \"MFA for all users\" policy or no "
        "\"block legacy auth\" policy is one credential stuffing run from "
        "a bad Monday. Policies in `enabledForReportingButNotEnforced` "
        "state **do not** block sign-ins — they only log what *would* "
        "have been blocked."
    ),
    code(
        "from azbluekit.checks.intermediate import ConditionalAccessCoverageCheck\n"
        "for f in ConditionalAccessCoverageCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.title} :: {f.detail}')"
    ),
    md(
        "## 4. Service principals are the new admins\n\n"
        "Non-human identities now outnumber humans in most tenants. "
        "A service principal with Graph `Directory.ReadWrite.All` is a "
        "silent Global Admin — no MFA, no device check, just a client "
        "secret somewhere in a pipeline."
    ),
    code(
        "from azbluekit.checks.intermediate import ServicePrincipalPermissionsCheck\n"
        "for f in ServicePrincipalPermissionsCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}')\n"
        "    print('   ', f.detail)\n"
        "    print('   owners:', f.evidence.get('owners'))"
    ),
    md(
        "## 5. Can you even see attacks?\n\n"
        "Every hunt query in notebook 03 assumes sign-in, audit, and "
        "Key Vault events are flowing to Log Analytics. If diagnostic "
        "settings aren't wired up, the hunt returns nothing — not "
        "because there's no attack, but because there's no data."
    ),
    code(
        "from azbluekit.checks.intermediate import DiagnosticSettingsCoverageCheck\n"
        "for f in DiagnosticSettingsCoverageCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}: {f.detail}')"
    ),
    md(
        "## What you learned\n\n"
        "- Entra ID role economics: eligible vs active, tier-0 vs tier-1.\n"
        "- Conditional Access as policy-as-code for identity.\n"
        "- Why workload identities deserve more scrutiny than user identities.\n"
        "- The logging pipeline underpinning everything in notebook 03.\n\n"
        "Next: **`03_expert_hunting.ipynb`** — actually hunt things."
    ),
])


# --------------------------------------------------------------------------- #
# 03 — expert hunting
# --------------------------------------------------------------------------- #
nb03 = nb([
    md(
        "# 03 — Expert: threat hunting\n\n"
        "You've fixed the obvious doors. Now assume someone got in anyway "
        "and look for the tracks. We'll correlate sign-in and audit "
        "streams in plain Python — the algorithms mirror the `.kql` files "
        "shipped under `azbluekit/kql/` so you can lift them straight into "
        "Sentinel."
    ),
    code(
        "from azbluekit.auth import build_client\n"
        "from azbluekit.checks.base import Context\n"
        "from azbluekit import kql\n\n"
        "ctx = Context(client=build_client(mock=True, subscription_id='mock-sub'))\n"
        "print('Bundled KQL hunts:')\n"
        "for name in kql.list_queries():\n"
        "    print(' -', name)"
    ),
    md(
        "## 1. Impossible travel\n\n"
        "The same user authenticating from two countries in less time "
        "than a plane could make is near-proof of token theft or a "
        "shared credential.\n\n"
        "Look at the raw KQL first:"
    ),
    code("print(kql.load('impossible_travel'))"),
    md("Same logic in Python, executed against the sign-in fixture:"),
    code(
        "from azbluekit.checks.expert import ImpossibleTravelCheck\n"
        "for f in ImpossibleTravelCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}: {f.detail}')"
    ),
    md(
        "## 2. Password spray\n\n"
        "Per-user lockouts miss sprays because the attacker only tries "
        "one or two passwords per account. Pivot on the **source IP** "
        "and look for a distinct-victim count crossing a threshold in a "
        "short window."
    ),
    code(
        "from azbluekit.checks.expert import PasswordSprayCheck\n"
        "for f in PasswordSprayCheck(min_victims=2, window_minutes=5).run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}: {f.detail}')\n"
        "    print('    users:', f.evidence.get('users'))"
    ),
    md(
        "## 3. Consent phishing\n\n"
        "No password theft, no MFA prompt — just a lure that drops the "
        "victim on a *real* Microsoft consent page for a malicious "
        "multi-tenant app. One click and the attacker's SP has "
        "`Mail.Read` + `offline_access` forever (until an admin revokes)."
    ),
    code(
        "from azbluekit.checks.expert import ConsentPhishingCheck\n"
        "for f in ConsentPhishingCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}')\n"
        "    print('    ', f.detail)"
    ),
    md(
        "## 4. Suspicious inbox rules (BEC persistence)\n\n"
        "After compromising a mailbox, attackers rarely stick around "
        "clicking buttons. They create a rule that forwards all invoice "
        "mail to an external address and quietly moves replies to "
        "`RSS Feeds` so the victim never sees the conversation."
    ),
    code(
        "from azbluekit.checks.expert import SuspiciousInboxRuleCheck\n"
        "for f in SuspiciousInboxRuleCheck().run(ctx):\n"
        "    print(f'[{f.severity.value}] {f.resource}: {f.detail}')"
    ),
    md(
        "## 5. Bring your own KQL\n\n"
        "Once you have a Log Analytics workspace you can run any bundled "
        "query directly. Uncomment the cell below after installing "
        "`azure-monitor-query` and exporting `AZURE_LOG_ANALYTICS_WORKSPACE_ID`:"
    ),
    code(
        "# from azure.identity import DefaultAzureCredential\n"
        "# from azure.monitor.query import LogsQueryClient\n"
        "# from datetime import timedelta\n"
        "# import os\n"
        "# \n"
        "# workspace = os.environ['AZURE_LOG_ANALYTICS_WORKSPACE_ID']\n"
        "# client = LogsQueryClient(DefaultAzureCredential())\n"
        "# result = client.query_workspace(\n"
        "#     workspace_id=workspace,\n"
        "#     query=kql.load('impossible_travel'),\n"
        "#     timespan=timedelta(days=1),\n"
        "# )\n"
        "# for row in result.tables[0].rows:\n"
        "#     print(row)"
    ),
    md(
        "## What you learned\n\n"
        "- Four foundational hunt patterns: travel, spray, consent, rules.\n"
        "- How to read and run KQL — the lingua franca of Azure SecOps.\n"
        "- Where to plug live Log Analytics data in.\n\n"
        "Next: **`04_attack_paths.ipynb`** — the step from 'here are some "
        "findings' to 'here is the story the adversary would tell'."
    ),
])


# --------------------------------------------------------------------------- #
# 04 — attack paths
# --------------------------------------------------------------------------- #
nb04 = nb([
    md(
        "# 04 — Attack-path thinking\n\n"
        "Individual findings undersell risk. A public storage account "
        "isn't a breach; a service principal that owns the subscription, "
        "holds `Directory.ReadWrite.All`, and has no human owner *is*. "
        "Expert blue teaming is about composing findings into the story "
        "an adversary would tell."
    ),
    code(
        "from azbluekit.auth import build_client\n"
        "from azbluekit.checks.base import Context\n"
        "from azbluekit.checks.expert import AttackPathCheck\n"
        "from azbluekit.checks import ALL_CHECKS\n\n"
        "ctx = Context(client=build_client(mock=True, subscription_id='mock-sub'))"
    ),
    md(
        "## 1. The worst composed chain\n\n"
        "The `AttackPathCheck` walks `principal → privilege → data` and "
        "yields one finding per end-to-end path it can draw through the "
        "tenant."
    ),
    code(
        "for f in AttackPathCheck().run(ctx):\n"
        "    print(f'*** {f.severity.value.upper()} ***')\n"
        "    print(f.detail)\n"
        "    for k, v in f.evidence.items():\n"
        "        print(f'  {k}: {v}')"
    ),
    md(
        "## 2. Build your own graph\n\n"
        "Attack-path analysis is really a graph problem: nodes are "
        "principals / roles / resources, edges are \"grants\" or "
        "\"controls\". Here's a toy version using the same fixtures, so "
        "you can see how the inputs compose without an external tool like "
        "BloodHound or Stormspotter."
    ),
    code(
        "import networkx as nx  # pip install networkx if needed\n"
        "\n"
        "G = nx.DiGraph()\n"
        "for u in ctx.client.users():\n"
        "    G.add_node(u['user_principal_name'], type='user', roles=u.get('directory_roles'))\n"
        "for sp in ctx.client.service_principals():\n"
        "    G.add_node(sp['display_name'], type='sp', graph_roles=sp.get('graph_app_roles'))\n"
        "for ra in ctx.client.role_assignments():\n"
        "    G.add_edge(ra['principal_name'], ra['scope'],\n"
        "               role=ra['role'], perm=ra['assignment_type'])\n"
        "for s in ctx.client.storage_accounts():\n"
        "    if s.get('allow_blob_public_access'):\n"
        "        G.add_edge(f\"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/{s['resource_group']}\",\n"
        "                   s['name'], rel='contains_public')\n"
        "print('nodes:', G.number_of_nodes(), 'edges:', G.number_of_edges())"
    ),
    md(
        "Now enumerate every path from a principal node to a public "
        "storage account — these are the chains a defender wants to break."
    ),
    code(
        "principals = [n for n, d in G.nodes(data=True) if d.get('type') in {'user', 'sp'}]\n"
        "public_stores = [s['name'] for s in ctx.client.storage_accounts()\n"
        "                 if s.get('allow_blob_public_access')]\n"
        "for p in principals:\n"
        "    for store in public_stores:\n"
        "        for path in nx.all_simple_paths(G, p, store, cutoff=4):\n"
        "            print(' -> '.join(path))"
    ),
    md(
        "## 3. Where to take this next\n\n"
        "- **Live data**: swap `build_client(mock=True)` for `mock=False` "
        "and wire the live facade methods in `azbluekit/auth.py` to the "
        "Azure SDK calls documented there.\n"
        "- **Sentinel**: push the `.kql` queries in `azbluekit/kql/` as "
        "Scheduled Analytic Rules.\n"
        "- **Graph scale**: replace this toy NetworkX graph with "
        "Microsoft's own [Stormspotter](https://github.com/Azure/Stormspotter) "
        "or [BloodHound OpenGraph](https://github.com/SpecterOps/BloodHound) "
        "for proper attack-path queries.\n"
        "- **Custom checks**: subclass `azbluekit.checks.base.Check` and "
        "add to `ALL_CHECKS`. Tests in `tests/test_checks.py` show the pattern."
    ),
])


# --------------------------------------------------------------------------- #

def write(name: str, notebook: nbf.NotebookNode) -> None:
    path = OUT / name
    OUT.mkdir(exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        nbf.write(notebook, fh)
    print("wrote", path)


if __name__ == "__main__":
    write("00_setup.ipynb", nb00)
    write("01_basic_posture.ipynb", nb01)
    write("02_intermediate_identity.ipynb", nb02)
    write("03_expert_hunting.ipynb", nb03)
    write("04_attack_paths.ipynb", nb04)
