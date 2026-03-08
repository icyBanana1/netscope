# NetScope

Modern network and web security scanner for authorized assessments.

NetScope is a clean, terminal-first tool for security teams, developers, and administrators who need a fast way to inspect exposed services, review HTTP security posture, collect TLS metadata, and export readable reports.

## Features

- Fast asynchronous TCP port scan
- HTTP and HTTPS probing
- Security header review
- TLS certificate inspection
- Lightweight technology fingerprinting
- DNS resolution and reverse lookup
- JSON and HTML report export
- Safe defaults for owned or authorized targets

## Project goals

NetScope is designed to be practical:

- easy to run on Windows, Linux, and macOS
- zero third-party runtime dependencies
- readable output for both engineers and managers
- modular codebase that is simple to extend

## Quick start

```bash
python -m netscope scan example.com
```

Scan selected ports and export both reports:

```bash
python -m netscope scan example.com --ports 22,80,443,8080 --json report.json --html report.html
```

Use the built-in top ports preset:

```bash
python -m netscope scan example.com --top-ports 50
```

## Command line options

```text
usage: python -m netscope scan TARGET [options]

positional arguments:
  TARGET                domain name or IP address

optional arguments:
  --ports               comma-separated list and ranges, e.g. 22,80,443,8000-8100
  --top-ports           number of ports from the built-in preset to scan
  --timeout             timeout in seconds for network operations
  --concurrency         maximum number of concurrent port checks
  --json                path to write a JSON report
  --html                path to write an HTML report
  --no-http             skip HTTP and HTTPS inspection
```

## Example output

```text
Target: example.com
Address: 93.184.216.34
Open ports: 80, 443

HTTP:
  80  http://example.com      200  text/html
  443 https://example.com     200  text/html

TLS:
  Subject: *.example.org
  Issuer: DigiCert TLS RSA SHA256 2020 CA1
  Expires: 2026-08-15 23:59:59 UTC

Security headers:
  Strict-Transport-Security: present
  X-Content-Type-Options: present
  Content-Security-Policy: missing
```

## Structure

```text
netscope/
├── netscope/
│   ├── core/
│   │   ├── dns.py
│   │   ├── headers.py
│   │   ├── http_probe.py
│   │   ├── ports.py
│   │   ├── tech.py
│   │   └── tls_probe.py
│   ├── output/
│   │   ├── console.py
│   │   ├── html_report.py
│   │   └── json_report.py
│   ├── cli.py
│   ├── models.py
│   └── utils.py
├── tests/
├── .github/workflows/
├── pyproject.toml
└── README.md
```

## Development

Run tests:

```bash
python -m unittest discover -s tests -v
```

Build a package:

```bash
python -m build
```

## Responsible use

Use NetScope only on systems you own or are explicitly authorized to assess.

## License

MIT
