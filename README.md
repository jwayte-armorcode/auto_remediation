# ArmorCode Auto-Remediation

Deterministic Python script that pulls vulnerability findings from the ArmorCode API, applies automated fixes for well-understood patterns, and creates GitHub pull requests. Findings that can't be auto-fixed get a GitHub Issue with remediation guidance from Anya.

This implements **Approach 1, Step 4b** from the ArmorCode Auto-Remediation Approaches document.

## Architecture

```
┌─────────────────┐     ┌──────────────────┐     ┌────────────────┐
│  ArmorCode API  │────▶│  auto_remediate   │────▶│  GitHub API    │
│  (findings)     │     │  (Python script)  │     │  (PR / Issue)  │
└─────────────────┘     └──────────────────┘     └────────────────┘
                               │
                        ┌──────┴───────┐
                        │   Fixers     │
                        │ ─────────── │
                        │ dependency   │  ← SCA version bumps
                        │ (extensible) │
                        └──────────────┘
```

## What It Fixes (Deterministically)

| Finding Type | Fix Applied | Manifest Files |
|---|---|---|
| SCA / Dependency vulnerabilities | Version bump to fixed version | `package.json`, `requirements.txt`, `pom.xml`, `build.gradle`, `Gemfile`, `go.mod` |

Findings outside these categories → GitHub Issue created with Anya's remediation guidance for manual review.

The fixer system is extensible — add new fixers in `fixers/` to handle additional patterns.

## Quick Start

### 1. Install Dependencies

```bash
pip3 install requests pyyaml
```

### 2. Configure Tokens

```bash
cp env.example .env
# Edit .env with your tokens:
#   ARMORCODE_TOKEN — ArmorCode API key (type: API)
#   GITHUB_TOKEN    — GitHub PAT with repo + PR write access
```

**ArmorCode API Key:** Navigate to Manage > Integrations > search "ArmorCode API" > Create New Key. Select type "API" and a role with findings read access.

**GitHub Token:** Generate a PAT at GitHub Settings > Developer Settings > Personal Access Tokens. Required scopes: `repo` (full control).

### 3. Configure Filters

Edit `config.yaml` to target the right findings:

```yaml
filters:
  severity: ["Critical", "High"]   # Which severities to process
  status: ["OPEN"]                  # Only open findings
  sources: ["Dependabot"]           # Specific SCA tools (empty = all)
  tags: ["armorcode.group:my-team"] # Scope to a team (empty = all)
```

### 4. Dry Run (Preview)

```bash
python3 auto_remediate.py --dry-run
```

This connects to ArmorCode, fetches findings, and logs what would happen — without creating any PRs or issues.

### 5. Run

```bash
python3 auto_remediate.py
```

## Usage

```
python3 auto_remediate.py [OPTIONS]

Options:
  --config PATH      Config file path (default: config.yaml)
  --dry-run          Preview mode — no PRs, issues, or status changes
  --finding-id ID    Process a single finding by ArmorCode ID
  --env PATH         Path to .env file (default: .env)
```

### Examples

```bash
# Process all matching findings
python3 auto_remediate.py

# Preview what would happen
python3 auto_remediate.py --dry-run

# Test with a single finding
python3 auto_remediate.py --finding-id 12345 --dry-run

# Use a different config
python3 auto_remediate.py --config production.yaml
```

## Configuration Reference

### `config.yaml`

| Key | Default | Description |
|---|---|---|
| `armorcode.base_url` | `https://app.armorcode.com` | ArmorCode tenant URL |
| `github.default_owner` | `""` | Fallback GitHub org/owner if not in finding data |
| `github.default_repo` | `""` | Fallback GitHub repo if not in finding data |
| `filters.severity` | `["Critical", "High"]` | Severity levels to process |
| `filters.status` | `["OPEN"]` | Finding statuses to process (uppercase: OPEN, CONFIRMED, etc.) |
| `filters.sources` | `[]` | SCA tool names to filter by (empty = all) |
| `filters.tags` | `[]` | ArmorCode tags to filter by (empty = all) |
| `remediation.auto_pr` | `true` | Create PRs for fixable findings |
| `remediation.fallback_issue` | `true` | Create Issues for unfixable findings |
| `remediation.dry_run` | `false` | Preview mode (also settable via `--dry-run` flag) |
| `remediation.branch_prefix` | `"auto-fix"` | Branch name prefix for fix branches |
| `remediation.pr_labels` | `["auto-remediation", "security"]` | Labels added to PRs |
| `remediation.issue_labels` | `["security", "needs-remediation"]` | Labels added to Issues |
| `remediation.max_prs_per_run` | `25` | Safety limit on PRs per execution |
| `remediation.update_armorcode_status` | `true` | Update finding status after PR/issue creation |
| `remediation.status_after_pr` | `"CONFIRMED"` | ArmorCode status to set after PR creation |

### Environment Variables

| Variable | Required | Description |
|---|---|---|
| `ARMORCODE_TOKEN` | Yes | ArmorCode API key (type: API) |
| `GITHUB_TOKEN` | Yes (unless dry-run) | GitHub PAT or App token |

## How It Works

```
1. Load config.yaml + .env tokens
2. Connect to ArmorCode API, fetch findings matching filters
3. For each finding:
   a. Extract repository info (owner/repo) from finding data
   b. Run through fixer registry — first match wins
   c. If fixable:
      - Read the target file from GitHub
      - Apply the deterministic fix (e.g., bump version in package.json)
      - Create a branch, commit the fix, open a PR
      - Update the ArmorCode finding status
   d. If not fixable:
      - Create a GitHub Issue with finding details + remediation guidance
4. Print summary
```

## Extending with New Fixers

Create a new file in `fixers/` following this pattern:

```python
# fixers/my_fixer.py
from .base import BaseFixer, FixResult

class MyFixer(BaseFixer):
    name = "my-fixer"

    def can_fix(self, finding: dict) -> bool:
        # Return True if this fixer handles this finding type
        return finding.get("source", "").lower() == "my-tool"

    def get_fix(self, finding: dict, file_content: str) -> FixResult | None:
        # Apply the fix and return a FixResult
        new_content = file_content.replace("bad", "good")
        if new_content == file_content:
            return None
        return FixResult(
            file_path="path/to/file",
            original=file_content,
            fixed=new_content,
            description="Fixed the bad thing",
        )
```

Then register it in `fixers/__init__.py`:

```python
from .my_fixer import MyFixer

ALL_FIXERS = [
    DependencyFixer(),
    MyFixer(),        # Add here
]
```

## File Structure

```
auto_remediation/
├── README.md              # This file
├── config.yaml            # Configuration (filters, behavior, defaults)
├── env.example            # Example .env file
├── auto_remediate.py      # Main entry point / CLI
├── armorcode_client.py    # ArmorCode API client
├── github_client.py       # GitHub API client
└── fixers/
    ├── __init__.py        # Fixer registry
    ├── base.py            # Base fixer class + FixResult
    └── dependency.py      # SCA dependency version bump fixer
```

## API Rate Limits

| API | Limit | Handling |
|---|---|---|
| ArmorCode | 100 req/min, 2 concurrent | Built-in retry on 429 with backoff |
| GitHub | 5,000 req/hour (PAT), 15,000 (App) | `max_prs_per_run` safety limit |

## Scheduling

Run as a cron job or GitHub Action for continuous remediation:

```bash
# Cron: run every 6 hours
0 */6 * * * cd /path/to/auto_remediation && python3 auto_remediate.py >> remediation.log 2>&1
```

```yaml
# GitHub Action: run daily
name: Auto-Remediation
on:
  schedule:
    - cron: '0 8 * * *'  # Daily at 8 AM UTC
  workflow_dispatch: {}    # Manual trigger

jobs:
  remediate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      - run: pip install requests pyyaml
      - run: python auto_remediate.py
        env:
          ARMORCODE_TOKEN: ${{ secrets.ARMORCODE_TOKEN }}
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```
