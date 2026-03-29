# reposcrub

`reposcrub` is a lightweight research prototype for local-first scanning of repositories, directories, files, and diff text for:
- secrets and credentials
- risky `.env` contents
- common PII patterns
- safe, reviewable remediation suggestions

Design goals:
- deterministic scanners first
- optional LLM assistance second
- masked output by default
- conservative remediation guidance
- simple CLI UX
- installable with `pipx` or runnable with `uv`
- hidden files included by default for repo scans because `.env`-style files are core targets

## Current scope

This first slice includes:
- CLI foundation with Typer
- normalized Pydantic result schema
- directory / file / diff text scanning
- lightweight built-in deterministic detectors
- masked terminal output and JSON output
- remediation suggestions for obviously structured assignments

Planned next:
- `detect-secrets` adapter
- stronger PII layer
- dry-run patch plans and conservative autofix
- optional OpenAI-compatible ambiguity resolution with masked inputs via the `llm` extra
- evaluation harness

## Run locally

```bash
python -m pip install -e .
reposcrub scan .
```

Or with uv:

```bash
uv run reposcrub scan .
```

## Example

```bash
reposcrub scan path/to/repo
reposcrub scan path/to/file.env --format json
reposcrub scan --input-type diff path/to/sample.diff
```
