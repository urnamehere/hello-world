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

## Getting started

### Prerequisites

- Python 3.10 or later
- `pip` and `venv` (ship with modern Python)
- (Optional) An Azure tenant — only if you later switch from bundled fixtures to live data. Mock mode needs no Azure access.

### 1. Clone the repo

```bash
git clone https://github.com/urnamehere/hello-world.git
cd hello-world
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
```

### 3. Install

For the CLI plus notebooks and tests in one go:

```bash
pip install -e ".[notebooks,dev]"
pip install nbformat                # only needed if you regenerate notebooks via scripts/build_notebooks.py
```

Skip the `[live]` extra for now — it pulls in the Azure SDKs, but `LiveClient` is currently a documented stub that raises if called. It adds weight without functionality until real SDK calls are wired in.

### 4. Smoke-test it

```bash
pytest                              # 6 tests, sub-second — should all be green
azbluekit list --tier basic         # the 6 basic-tier checks with their lessons
azbluekit run  --tier all --mock    # 31 findings against the bundled fixtures
azbluekit teach BASIC-NET-001       # the lesson for one specific check
azbluekit kql                       # list bundled KQL hunts
azbluekit kql impossible_travel     # print a single hunt query
```

If `pytest` passes and `azbluekit run` prints a Rich-formatted table of findings, you're set up.

### 5. (Optional) Launch the lab GUI

A small Flask web UI lets you mutate the simulated tenant in the browser
and watch checks fire or clear in real time — handy for "what does my
fixture have to look like for this finding to disappear?" experiments.

```bash
pip install -e ".[gui]"
azbluekit gui                       # http://127.0.0.1:5000
azbluekit gui --port 8080 --debug   # custom port + autoreload
```

Open the page, pick a fixture from the sidebar (storage accounts, NSGs,
users, conditional access, sign-in logs, …), edit the JSON, save, and
reload the findings page. The lab keeps everything in memory — bundled
fixtures on disk are never modified, and the **Reset fixtures** button
restores the original state.

### 6. Open the notebooks

```bash
jupyter lab notebooks/
```

Start with `00_setup.ipynb` and proceed in order:

- `00_setup.ipynb` — orientation, fixture peek
- `01_basic_posture.ipynb` — public storage, wide-open NSGs, stale guests, MFA gaps
- `02_intermediate_identity.ipynb` — Entra role sprawl, PIM, Conditional Access, service principals
- `03_expert_hunting.ipynb` — KQL-style correlation: impossible travel, sprays, consent phishing
- `04_attack_paths.ipynb` — composing findings into end-to-end adversary narratives

Every cell runs against the local fixtures — no Azure tenant required.

### Going live (optional)

Live mode is currently a documented stub: every method on `LiveClient` raises `LiveClientError` until you wire it to the matching Azure SDK call (each accessor in `azbluekit/auth.py` documents which SDK method to use). Once wired up:

```bash
pip install -e ".[live]"
az login
azbluekit run --tier basic --subscription <sub-id> --tenant <tenant-id>
```

You can also pipe results to JSON for downstream tooling:

```bash
azbluekit run --tier all --mock --format json > report.json
```

### Troubleshooting

- **`azbluekit: command not found`** — the virtualenv isn't active, or `pip install -e .` failed. Check `which azbluekit`.
- **`ModuleNotFoundError: nbformat`** — only matters if you run `scripts/build_notebooks.py`. The committed `.ipynb` files work without it.
- **`FileNotFoundError` on a fixture** — run commands from the repo root. Fixtures resolve relative to the source tree, so installs from a built wheel currently won't find them.
- **Windows: `OSError: [Errno 2] No such file or directory` deep inside `msgraph\generated\…`** — `msgraph-sdk` ships request-builder paths longer than Windows' default 260-char `MAX_PATH`. Two fixes: (a) skip the `[live]` extra (mock mode doesn't need it), or (b) enable long paths system-wide with `Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name 'LongPathsEnabled' -Value 1` from an elevated PowerShell, then reboot and reinstall. WSL also avoids the issue entirely.
- **Windows: `WARNING: The script azbluekit.exe is installed in '…\Scripts' which is not on PATH`** — either add that `Scripts` folder to your user `Path`, or run the CLI as a module: `python -m azbluekit.cli run --tier basic --mock`.

## Layout

```
azbluekit/
  checks/            one module per tier, each check is a small class
  kql/               library of hunt queries (loadable at runtime)
  gui/               Flask lab UI: editable fixtures + live findings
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
The lab GUI mutates only the in-memory copy of the bundled fixtures and
never writes back to disk or to any Azure tenant.
