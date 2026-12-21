# Changelog

All notable changes to ssrfmap. Dates are from the git history.

## Unreleased

### Added
- `pyproject.toml`: install with `pipx install git+https://github.com/zwanski2019/ssrfmap` and run `ssrfmap`. Dependencies: `cryptography>=41`, `httpx>=0.23,<0.28` (the code passes `proxies=` to `httpx.Client`, which httpx 0.28 removed).
- Terminal demo of the real `--help` (`assets/demo.svg`).
- CI smoke test (compile, syntax lint, `ssrfmap --help` on Python 3.9, 3.11, 3.13).
- CONTRIBUTING.md, SECURITY.md, issue and PR templates.

### Changed
- README restructured: install, usage with flag table, payload set, how OAST correlation works. Notes that this is not swisskyrepo/SSRFmap.

## 2026-12-17
- README: community onboarding, responsible use and result interpretation (#1).

## 2026-12-14
- Added the MIT license.

## 2026-05-22
- First public version: single-file blind SSRF scanner (`ssrfmap.py`) with an Interactsh client (RSA-OAEP + AES-CFB decryption), 14 payloads and per-payload token correlation.
