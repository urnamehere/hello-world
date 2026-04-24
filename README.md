# azbluekit — Azure Blue Team Learning Kit

A Python toolkit + Jupyter curriculum that takes you from **basic** Azure
hygiene auditing to **expert** threat hunting with KQL. Every check is
written to do double duty: it audits your tenant *and* teaches you what it
is looking for, why it matters, and how the underlying attack works.

## Learning path

| Tier | Focus | What you learn |
|---|---|---|
| **Basic** | Posture & hygiene | Read-only inventory: public storage, wide-open NSGs, stale guests, missing MFA, unprotected Key Vaults |
| **Intermediate** | Identity & detection controls | Global Admin sprawl, PIM, Conditional Access gaps, risky service principals, Defender recommendations, diagnostic settings |
| **Expert** | Threat hunting | KQL against `SigninLogs` / `AuditLogs` / `AzureActivity`, consent phishing, suspicious inbox rules, attack-path correlation, custom analytic rules |

Each tier has a matching notebook under `notebooks/`.

## Install

```bash
pip install -e .
```

## Run

Offline (uses bundled fixtures — **recommended for learning**):

```bash
azbluekit run --tier basic --mock
azbluekit run --tier intermediate --mock
azbluekit run --tier expert --mock
azbluekit run --tier all --mock --format json > report.json
```

Live (needs `AZURE_TENANT_ID` + `az login` or a service principal):

```bash
az login
azbluekit run --tier basic --subscription <sub-id>
```

## Notebooks

```bash
jupyter lab notebooks/
```

- `01_basic_posture.ipynb` — start here
- `02_intermediate_identity.ipynb`
- `03_expert_hunting.ipynb`
- `04_attack_paths.ipynb`

## Layout

```
azbluekit/
  checks/            one module per tier, each check is a small class
  kql/               library of hunt queries (loadable at runtime)
  auth.py            credential + client factory (live or mock)
  mock.py            fixture-backed fakes for offline learning
  reporting.py       text + json renderers, severity + ATT&CK tags
  cli.py             `azbluekit` entry point
fixtures/            JSON snapshots of a deliberately-insecure tenant
notebooks/           learning path, tier-by-tier
tests/               unit tests that run against fixtures
```

## Safety

This is a **defensive / audit** tool. It only performs read operations
against the Microsoft Graph and Azure Resource Manager APIs. There is no
mutation code path — every check is wired through read-only SDK methods.
