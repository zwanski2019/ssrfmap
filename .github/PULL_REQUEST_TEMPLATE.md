## What this changes

<!-- One or two sentences. Link the issue if there is one: Fixes #123 -->

## How I tested it

<!-- Command(s) run and where: local fixture, lab you control, or an authorised target. No real customer data. -->

## Checklist

- [ ] `ruff check --select E9,F63,F7,F82 .` and `python -m py_compile ssrfmap.py` pass
- [ ] `ssrfmap --help` still works
- [ ] CHANGELOG.md updated under `Unreleased`
- [ ] No secrets, cookies or private targets in the diff
