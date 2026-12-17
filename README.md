# Credential Leak Scanner

A command-line tool that finds **leaked API keys, tokens, and passwords** in source code and **git history** before they reach a public repository.

Committing a credential is one of the most common ways cloud accounts get compromised, and deleting it in a later commit does not help: the key is still in the history for anyone who clones the repo. `credscan` catches it at commit time, in CI, or after the fact.

```text
$ credscan . --history
[HIGH] GitHub personal access / OAuth token
    settings.py:2:10 (commit 26381ec1bece)
    match: ghp_************************oCLr  entropy: 4.62

1 finding(s), 1 high severity. Rotate any real secret: deleting it is not enough.
```

## Features

- **13 detection rules**: AWS, GitHub, Slack, Stripe, Google, Anthropic and OpenAI keys, PEM private keys, JWTs, passwords in database URLs, and hard-coded `password = "..."` style assignments.
- **Shannon-entropy filtering** so random-looking strings are flagged while placeholders (`changeme`, `your-api-key`, `${VAR}`, `os.environ[...]`, AWS's `...EXAMPLE` key) are not.
- **Git history scanning** (`--history`): checks every line *added* in past commits, so secrets that were "deleted" are still found, with the commit hash.
- **Redacted output**: findings show only the first and last 4 characters, so the report itself never leaks the secret.
- **Text, JSON, and SARIF output**: SARIF uploads directly to GitHub code scanning.
- **CI and pre-commit friendly**: exit code `1` when findings meet `--fail-on` severity, `0` when clean.
- **No dependencies**: pure Python standard library.

## Install

```bash
git clone https://github.com/arsheri07/credential-leak-scanner
cd credential-leak-scanner
pip install -e .
```

## Usage

```bash
credscan                      # scan the current directory
credscan src/ config.yml      # scan specific paths
credscan . --history          # also scan git history
credscan . --format sarif > results.sarif
credscan . --fail-on high     # only fail the build on high-severity findings
cat file.txt | credscan --stdin
```

### Suppressing false positives

- Add `# credscan: ignore` to a line to skip it.
- List glob patterns in a `.credscanignore` file at the scan root (e.g. `tests/fixtures/*`).

### Adopting on an existing repo (baseline)

```bash
credscan . --write-baseline .credscan-baseline.json   # record what's there today
credscan . --baseline .credscan-baseline.json         # only fail on new findings
```

The baseline stores a short hash of each finding (rule, file and secret), never the secret itself. A finding keeps its identity if its line number changes, so unrelated edits don't bring old findings back. Rotate the real secrets anyway; a baseline only stops the noise.

### Pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/arsheri07/credential-leak-scanner
    rev: v1.0.0
    hooks:
      - id: credscan
```

### GitHub Actions

```yaml
- run: pip install git+https://github.com/arsheri07/credential-leak-scanner
- run: credscan . --format sarif > results.sarif || true
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

## How it works

1. Walk the target, skipping binary files, files over 2 MB, and vendor folders (`.git`, `node_modules`, virtualenvs).
2. Run each line through regular expressions for known credential formats. The first capture group is the secret itself.
3. Compute the **Shannon entropy** of the captured value (bits per character). Real keys are random, so they score high; words and placeholders score low and are dropped.
4. Drop values that contain placeholder hints (`example`, `changeme`, `${`, `getenv`, ...).
5. With `--history`, parse `git log -p` and run the same checks on every added line, tracking file and line number per commit.

## Tests

```bash
pip install -e ".[dev]"
pytest -q
```

46 tests cover every rule, baselines, false-positive cases, redaction, ignore files, git history (a secret added and then deleted is still found), and the CLI's exit codes and output formats. The test suite builds its fake keys at runtime, so this repository passes its own scan.

## Limitations

Regex and entropy rules catch common formats but not everything: a custom internal token with no recognizable prefix and a low-entropy password will be missed. Treat this as one layer of defense, alongside keeping secrets in environment variables or a secrets manager.

## Benchmark

`python3 bench/benchmark.py` (no dependencies, seeded, all fake secrets generated at runtime). Results on Python 3.14:

| What | Result |
|---|---|
| Recall on 1,300 fake-but-realistic secrets (100 per rule family, 13 families) | **100%** |
| Secret lookalikes flagged (400 placeholders / low-entropy values), regex alone | 83.8% (335) |
| Same lookalikes, with the entropy + placeholder filter | **0%** (0): the filter removes every one |
| Clean real code: Python 3.14 standard library, tests excluded (613 files, 305,027 lines, 11.3 MB) | **0** false positives |
| Throughput on that code | ~85,000 lines/s (~3.2 MB/s) on a laptop |

The benchmark also caught a real bug: Google API keys (and Anthropic, OpenAI, JWT and Slack tokens) can end in `-` or `_`, and a trailing `\b` dropped them when a quote followed. Those rules now end in a lookahead instead; a regression test covers it.

## License

MIT
