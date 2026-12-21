# ssrfmap

**Blind SSRF detection with out-of-band (OAST) callback correlation, for bug bounty hunters and pentesters.** ssrfmap registers its own [Interactsh](https://github.com/projectdiscovery/interactsh) session, fires 14 SSRF payloads into one parameter, each tagged with a unique token, then decrypts the callbacks and tells you exactly which payload made the server call out, and over DNS or HTTP.

> Not to be confused with [swisskyrepo/SSRFmap](https://github.com/swisskyrepo/SSRFmap): this is a different, smaller tool focused on confirming *blind* SSRF through OAST callbacks.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![CI](https://github.com/zwanski2019/ssrfmap/actions/workflows/ci.yml/badge.svg)](https://github.com/zwanski2019/ssrfmap/actions/workflows/ci.yml)
[![Last commit](https://img.shields.io/github/last-commit/zwanski2019/ssrfmap)](https://github.com/zwanski2019/ssrfmap/commits/main)
[![GitHub stars](https://img.shields.io/github/stars/zwanski2019/ssrfmap?style=social)](https://github.com/zwanski2019/ssrfmap/stargazers)

[Features](#features) • [Install](#install) • [Usage](#usage) • [How it works](#how-it-works) • [Contributing](#contributing)

![ssrfmap --help](assets/demo.svg)

## Features

- **Built-in Interactsh client.** RSA-2048 keypair, registration, polling and decryption (RSA-OAEP-SHA256 batch key, AES-256-CFB per interaction). No separate `interactsh-client` binary needed.
- **Per-payload attribution.** Every OAST payload gets its own token label (`z00ssrf.<your-host>`, `z01ssrf...`), so each callback maps back to the exact technique that triggered it.
- **DNS vs HTTP verdicts.** An HTTP callback means the server made the request (`CONFIRMED`); a DNS-only callback means it resolved the host but no request followed (`PARTIAL`).
- **14 payloads in two groups.** 6 OAST-tracked (direct, Gopher, Dict, `@`/`#` parser confusion, redirect to IMDS) and 8 response-only (decimal, octal and hex IP, IPv6 loopback, `localhost`, `0.0.0.0`, AWS IMDS, GCP metadata).
- **Metadata leak check.** Flags AWS and GCP metadata markers (`ami-id`, `instance-identity`, `AccessKeyId`, `SecretAccessKey`, `computeMetadata`) in the response body.
- **Self-hosted collaborator.** `--collaborator` points at your own Interactsh server.
- **Matrix plus JSON.** Technique / Detect / Token / Callback / Verdict table, and a JSON report with the per-payload history and every decrypted interaction.

## Install

Python 3.9+. One-liner with [pipx](https://pipx.pypa.io) or [uv](https://docs.astral.sh/uv/):

```bash
pipx install git+https://github.com/zwanski2019/ssrfmap
# or
uv tool install git+https://github.com/zwanski2019/ssrfmap
```

Try it without installing:

```bash
uvx --from git+https://github.com/zwanski2019/ssrfmap ssrfmap --help
```

From source:

```bash
git clone https://github.com/zwanski2019/ssrfmap
cd ssrfmap
pip install "httpx>=0.23,<0.28" "cryptography>=41"
python3 ssrfmap.py --help
```

httpx is pinned below 0.28 because ssrfmap passes `proxies=` to `httpx.Client`, which httpx 0.28 removed.

## Usage

```bash
# GET parameter, session cookie, wait 15 s for callbacks
ssrfmap --url "https://target.example/api?fetch=x" --param fetch \
  --headers "Cookie: session=abc123" --wait 15

# POST form field (existing query parameters stay in the URL)
ssrfmap --url "https://target.example/webhook/test" --param callback_url --method POST

# Your own Interactsh server instead of the public oast.fun
ssrfmap --url "https://target.example/preview?u=x" --param u --collaborator oast.example.net

# Several headers, through Burp, custom report path
ssrfmap --url "https://target.example/img?src=x" --param src \
  --headers $'Cookie: session=abc123\nAuthorization: Bearer eyJ...' \
  --proxy http://127.0.0.1:8080 --output img_ssrf.json
```

| Flag | Default | Description |
|---|---|---|
| `--url URL` | required | Target URL. Its existing query parameters are kept. |
| `--param PARAM` | required | Parameter to inject the payloads into. |
| `--method METHOD` | `GET` | `POST` sends the payload as a form field; any other value sends a GET with the payload in the query string. |
| `--headers HEADERS` | none | Extra headers, newline-separated. |
| `--proxy PROXY` | none | Proxy for requests to the target (not for the collaborator). |
| `--collaborator HOST` | `oast.fun` | Interactsh server to register with. |
| `--wait SECONDS` | `10` | How long to wait after the last payload before polling. Raise it for slow, async backends. |
| `--output FILE` | `ssrfmap_results.json` | JSON report path. |

Requests to the target use `User-Agent: ssrfmap/2.0`, do not follow redirects (so a redirect chain is tested server-side, not by ssrfmap) and do not verify TLS certificates.

### Payload set

| Detection | Techniques |
|---|---|
| **OAST-trackable** | Direct callback, Gopher, Dict, parser confusion (`@` / `#`), redirect to IMDS |
| **Response-only** | Decimal / octal / hex IP, IPv6 `[::1]`, `localhost`, `0.0.0.0`, AWS IMDS, GCP metadata |

Response-only payloads target internal addresses that never reach your collaborator. They are detected only through metadata markers in the response body; the `Detect` column shows which group each payload is in. The redirect-to-IMDS payload is tracked by its callback; whether a redirect then happens depends on what your collaborator answers.

### Verdicts

| Callback | Meaning | Verdict |
|---|---|---|
| HTTP interaction | The server actually made the request | **CONFIRMED** |
| Metadata markers in the response | Internal metadata content came back | **CONFIRMED** (`Response leak`) |
| DNS interaction only | The host was resolved, no request followed | **PARTIAL** |
| None | No callback received | NONE |

## How it works

Blind SSRF leaves no trace in the response; the only signal is the server making an outbound request to a host you control. ssrfmap speaks the Interactsh protocol for this:

1. Generate an RSA-2048 keypair; register the public key, a secret and a 20-character correlation id with the server.
2. The registered host is `{correlation_id}{13 random chars}.{server}` (for example `...oast.fun`).
3. Each OAST payload prepends a **unique token label** (`{token}.{host}`), so every callback is individually attributable.
4. After `--wait` seconds, poll `/poll`. The server returns one RSA-OAEP-encrypted AES key for the batch, plus per-interaction blobs (`16-byte IV ‖ AES-256-CFB ciphertext`).
5. Decrypt the batch key with the private RSA key, CFB-decrypt each blob and match the token back to the payload. An HTTP interaction upgrades a payload to `CONFIRMED`; a DNS one marks it `PARTIAL`.

**Notes.** GCP's real metadata endpoint requires a `Metadata-Flavor: Google` header, so that payload is flagged but may need a header-injection SSRF to fully exploit. The default collaborator is the public `oast.fun`; use your own Interactsh server when the program or engagement requires it.

## Legal

Use ssrfmap only on applications you are explicitly authorised to test, with a collaborator you control or are permitted to use, and only where the program allows out-of-band testing. Do not probe cloud metadata, internal networks or third-party infrastructure unless that exact activity is authorised.

Treat callback evidence as sensitive: keep personal data and secrets out of payloads, restrict access to interaction logs and delete test data when the engagement requires it. A positive callback shows an interaction with your collaborator, not the impact: correlate the token, request context and timing, and reproduce with a harmless marker without retrieving credentials or private metadata.

## Contributing

Bug reports, new payloads and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues in ssrfmap itself privately, as described in [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE) © Mohamed Zwanski ([zwanski.bio](https://zwanski.bio)), Zwanski Tech / Tinosoft Informatique

## More tools by [@zwanski2019](https://github.com/zwanski2019)

- [huntleash](https://github.com/zwanski2019/huntleash): scope firewall for AI hacking agents
- [forkgap](https://github.com/zwanski2019/forkgap): find the forks, branches and vendored copies a security fix never reached
- [patchsiblings](https://github.com/zwanski2019/patchsiblings): variant analysis from a repository's own security-fix history
- [racepwn](https://github.com/zwanski2019/racepwn): HTTP/2 single-packet race condition harness
- [ssrfmap](https://github.com/zwanski2019/ssrfmap): blind SSRF detection with Interactsh OAST correlation
- [subtak](https://github.com/zwanski2019/subtak): subdomain takeover verification scanner
- [routez](https://github.com/zwanski2019/routez): concurrent API route and method fuzzer
