"""Reproducible benchmark for credscan.

Measures, on a seeded synthetic corpus plus real Python source code:
  * recall on fake-but-realistic secrets (one block per rule family)
  * false positives on secret *lookalikes* (placeholders, low-entropy values),
    with and without the entropy + placeholder filter
  * false positives and throughput on a clean, real codebase (the Python
    standard library that ships with the interpreter running this script)

Run:  python3 bench/benchmark.py            (no dependencies)
All fake secrets are generated at runtime, so this file passes its own scan.
"""

import os
import random
import string
import sys
import sysconfig
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from credscan.entropy import shannon_entropy  # noqa: E402
from credscan.rules import RULES  # noqa: E402
from credscan.scanner import scan_text, iter_files  # noqa: E402

SEED = 2026
PER_FAMILY = 100
rng = random.Random(SEED)
AN = string.ascii_letters + string.digits
UP = string.ascii_uppercase + string.digits


def r(n, alphabet=AN):
    return "".join(rng.choice(alphabet) for _ in range(n))


# ---------------------------------------------------------------- positives
def positives():
    makers = {
        "aws-access-key-id": lambda: f'AWS_ACCESS_KEY_ID = "AKIA{r(16, UP)}"',
        "aws-secret-access-key": lambda: f'aws_secret_access_key = "{r(40, AN + "/+")}"',
        "github-token": lambda: f'token: gh{rng.choice("pousr")}_{r(36)}',
        "github-fine-grained-token": lambda: f"GH_TOKEN=github_pat_{r(82, AN + '_')}",
        "slack-token": lambda: f'SLACK_BOT = "xox{rng.choice("abp")}-{r(12, string.digits)}-{r(24)}"',
        "stripe-secret-key": lambda: f"stripe.api_key = 'sk_live_{r(24)}'",
        "google-api-key": lambda: f'"apiKey": "AIza{r(35, AN + "_-")}"',
        "anthropic-api-key": lambda: f"ANTHROPIC_API_KEY=sk-ant-{r(48, AN + '_-')}",
        "openai-api-key": lambda: f"OPENAI_API_KEY=sk-proj-{r(48, AN + '_-')}",
        "private-key": lambda: "-----BEGIN " + rng.choice(["RSA ", "EC ", "OPENSSH ", ""]) + "PRIVATE KEY-----",
        "jwt": lambda: f"Authorization: Bearer eyJ{r(20)}.eyJ{r(40)}.{r(43, AN + '_-')}",
        "database-url-password": lambda: f"DATABASE_URL=postgres://app:{r(18)}@db.internal:5432/prod",
        "generic-secret-assignment": lambda: f'client_secret = "{r(28)}"',
    }
    return {fam: [mk() for _ in range(PER_FAMILY)] for fam, mk in makers.items()}


# --------------------------------------------------------------- lookalikes
def lookalikes():
    words = ["changeme123", "password123", "your_api_key_here", "example_secret_value",
             "dummy-token-value", "placeholder123", "${API_TOKEN}", "{{ secret }}",
             "<YOUR_KEY_HERE>", "xxxxxxxxxxxxxxxx", "****************", "os.environ['KEY']"]
    out = []
    for _ in range(PER_FAMILY * 4):
        kind = rng.randrange(8)
        if kind == 0:
            out.append(f'password = "{rng.choice(words)}"')
        elif kind == 1:
            out.append(f'api_key = "{rng.choice(words)}"')
        elif kind == 2:  # syntactically an AWS key id, but all one letter
            c = rng.choice(UP)
            out.append(f'AWS_ACCESS_KEY_ID = "AKIA{c * 16}"')
        elif kind == 3:
            out.append("stripe.api_key = 'sk_live_" + "x" * 24 + "'")
        elif kind == 4:
            out.append(f"token: ghp_{rng.choice(string.ascii_lowercase) * 36}")
        elif kind == 5:
            out.append("DATABASE_URL=postgres://user:" + rng.choice(["password", "changeme", "example1"]) + "@localhost/db")
        elif kind == 6:
            out.append(f'secret = "{rng.choice(["aaaaaaaaaa", "1234567890", "abcabcabcabc"])}"')
        else:
            out.append(f'auth_token = os.environ.get("AUTH_TOKEN", "{rng.choice(words)}")')
    return out


# -------------------------------------------------------- regex-only baseline
def scan_regex_only(text):
    """Same rules, but with the entropy threshold and placeholder check turned off."""
    hits = []
    for line in text.splitlines():
        seen = set()
        for rule in RULES:
            for m in rule.pattern.finditer(line):
                if m.group(1) not in seen:
                    seen.add(m.group(1))
                    hits.append(rule.id)
    return hits


def main():
    pos = positives()
    total_pos = sum(len(v) for v in pos.values())
    found = 0
    per_family = {}
    for fam, lines in pos.items():
        hit = sum(1 for ln in lines if scan_text(ln))
        per_family[fam] = hit
        found += hit
    looks = lookalikes()
    fp_full = sum(1 for ln in looks if scan_text(ln))
    fp_regex = sum(1 for ln in looks if scan_regex_only(ln))

    stdlib = Path(sysconfig.get_paths()["stdlib"])
    files, size, lines, fp_real = 0, 0, 0, 0
    real_hits = []
    t0 = time.perf_counter()
    for p in iter_files(stdlib, ["test/*", "*/test/*", "tests/*", "*/tests/*", "site-packages/*", "idlelib/*"]):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files += 1
        size += len(text.encode())
        lines += text.count("\n")
        f = scan_text(text, str(p))
        fp_real += len(f)
        real_hits += [(x.rule_id, os.path.relpath(p, stdlib)) for x in f]
    dt = time.perf_counter() - t0

    print("credscan benchmark (seed %d)" % SEED)
    print(f"Recall on fake secrets:            {found}/{total_pos} = {100 * found / total_pos:.1f}%")
    for fam, hit in per_family.items():
        if hit != PER_FAMILY:
            print(f"   missed in {fam}: {PER_FAMILY - hit}")
    print(f"Lookalikes flagged, regex only:    {fp_regex}/{len(looks)} = {100 * fp_regex / len(looks):.1f}%")
    print(f"Lookalikes flagged, full scanner:  {fp_full}/{len(looks)} = {100 * fp_full / len(looks):.1f}%")
    if fp_regex:
        print(f"False positives cut by the filter: {100 * (fp_regex - fp_full) / fp_regex:.1f}%")
    print(f"Clean real code (Python {sys.version.split()[0]} stdlib, tests excluded):")
    print(f"   {files} files, {lines:,} lines, {size / 1e6:.1f} MB scanned in {dt:.2f}s"
          f" = {lines / dt:,.0f} lines/s, {size / 1e6 / dt:.2f} MB/s")
    print(f"   findings: {fp_real}")
    for rule_id, path in real_hits[:10]:
        print(f"     {rule_id}: {path}")


if __name__ == "__main__":
    main()
