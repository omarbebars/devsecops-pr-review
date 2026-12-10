# DevSecOps PR Review

A tool that reads a GitHub pull request and tells you which of the new lines have security problems.

## What it does, in plain words

When someone wants to change code on GitHub, they open a pull request: "here are my changes, please check them before they go in." Reviewing that by eye is slow, and security mistakes are easy to miss.

This tool downloads the files a pull request changed, runs four well-known security scanners over them, and gives back a list of problems found in the lines that person added. Old problems that were already in the code are left out, since they aren't the new author's fault.

The scanners are good at finding things, but they also flag a lot of harmless code. On a small test file with two real problems, they raised seven alerts. After enough false alarms, developers stop reading the alerts at all.

The next part of this project adds an AI step that goes through each alert and marks it as a real problem or a false alarm, with a one-line reason. Nothing gets hidden: every alert the AI dismisses still shows up in a separate section so a person can check its work. A human also has to approve the review before anything is posted to GitHub.

## Where the project is right now

| Step | Status |
|---|---|
| Download a pull request and its changed files | Done |
| Run the four scanners and put their results in one format | Done |
| AI that sorts real problems from false alarms | Next |
| Hand-labelled test set to measure how good the AI is | Planned |
| Running as a server that GitHub calls automatically | Planned |
| Human approval before posting a comment | Planned |

The aim is to finish with a measured result, something like "the AI removed X% of the noise and still caught Y% of the real problems" on a set of pull requests I labelled by hand. There are no numbers yet because that part isn't built. They will go at the top of this page when they exist.

## An example

I opened a test pull request that adds this file:

```python
import subprocess
PASSWORD = "hunter2supersecret123"
def run(cmd):
    subprocess.call(cmd, shell=True)
```

The tool reported seven alerts:

| Line | Scanner | What it said | Real problem? |
|---|---|---|---|
| 1 | bandit | Be careful with the subprocess module | No, importing it is fine |
| 2 | bandit | Possible hardcoded password | Yes |
| 2 | detect-secrets | Possible secret | Yes (same password) |
| 4 | bandit | `shell=True` is a security issue | Yes |
| 4 | semgrep | Command built from a variable | Yes (same line) |
| 4 | semgrep | `shell=True` is dangerous | Yes (same line) |
| 4 | semgrep | Return value not checked | Not a security issue |

That's seven alerts for two actual problems: a password typed into the code, and a command that lets whoever controls `cmd` run anything on the machine. Cutting that noise down is the job of the AI step.

## The scanners

| Scanner | Looks for |
|---|---|
| [ruff](https://docs.astral.sh/ruff/) | Common Python mistakes and bugs |
| [bandit](https://bandit.readthedocs.io/) | Security issues in Python code |
| [semgrep](https://semgrep.dev/) | Security issues, using a large set of community rules |
| [detect-secrets](https://github.com/Yelp/detect-secrets) | Passwords, API keys and tokens left in code |

The first three run on Python files. detect-secrets runs on every changed file, since a leaked key can sit in a config file just as easily.

## Try it yourself

You need Python 3.12 and Git.

```sh
git clone https://github.com/omarbebars/devsecops-pr-review.git
cd devsecops-pr-review
python -m venv .venv
```

Activate the environment. On Windows:

```powershell
.venv\Scripts\activate
```

On macOS or Linux:

```sh
source .venv/bin/activate
```

Then install everything and download the semgrep rules:

```sh
pip install -r requirements.txt
python scripts/fetch_semgrep_rules.py
```

Scan any public pull request by giving the repository and the PR number:

```sh
python -m src.cli PyCQA/bandit 1459
```

The first line of output is a summary, like `5 files, 4 raw findings, 0 on changed lines`. After that comes the list of findings as JSON, one entry per problem with the file, the line, how serious it is, and the code around it. Add `--all-lines` to also see problems outside the lines the pull request added.

GitHub only allows about 60 requests an hour without logging in. For private repositories, or if you hit that limit, create a token on GitHub (Settings, Developer settings, Personal access tokens) with read access, and set it before running:

```powershell
$env:GITHUB_TOKEN = "your_token"      # Windows PowerShell
```

```sh
export GITHUB_TOKEN=your_token        # macOS / Linux
```

## Running the tests

```sh
python -m pytest
```

The tests include a small file with planted vulnerabilities, so they check that the scanners really catch an SQL injection, a `shell=True` call and a hardcoded AWS key. They take about a minute because semgrep is slow to start.

## Running with Docker

```sh
cp .env.example .env          # then set POSTGRES_PASSWORD in .env
docker compose up -d postgres
docker compose run --rm app python -m pytest
docker compose run --rm app python -m src.cli PyCQA/bandit 1459
```

The database isn't used yet. It's there for the approval step, which needs to remember a paused review even if the server restarts.

## Design choices

The scanners always run. Later, an AI step will be allowed to add extra scans for a pull request, but it will never be able to switch a scan off. If a security check can be skipped by a model having a bad day, it isn't much of a check.

If a scanner crashes, the tool stops with an error instead of reporting zero problems. "Nothing found" and "didn't run" must never look the same. If a scanner can't read one file (for example because the file has a syntax error), that shows up as its own finding instead of being skipped.

Scanner versions and the semgrep rule set are pinned to exact versions. Otherwise results would change from week to week and there would be no fair way to compare two runs.

The code in a pull request is treated as untrusted. It's written to a temporary folder and only read by the scanners, never run. File paths that try to escape that folder are refused.

## Project layout

```
src/
  cli.py                 run a scan from the command line
  graph/
    state.py             data shapes: a pull request, a changed file, a finding
    nodes/
      ingest.py          talks to GitHub, works out which lines were added
      scanners.py        runs the four scanners and normalises their output
scripts/
  fetch_semgrep_rules.py downloads the pinned semgrep rules
tests/                   automated tests
```

## What's next

1. The AI triage step, one alert at a time, with a fixed set of answers: real problem, false alarm, or "not enough context to tell".
2. A labelled test set of 25 to 40 real pull requests, and a script that scores the AI against those labels.
3. Turning it into a service: GitHub sends a webhook when a pull request opens, the review is prepared, and it waits for a person to approve it before posting.
