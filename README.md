# Dependency Risk Scanner

Offline npm audit JSON triage tool with severity thresholds, concise package reports and CI gating.

![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![License MIT](https://img.shields.io/badge/License-MIT-green)

## Quick start

Python 3.10+; standard library only. Clone or extract the repository, then run from its root.

In your JavaScript application, generate a report with `npm audit --json > audit.json` (npm may return a nonzero exit status when it finds vulnerabilities). Then run:

```bash
python3 risk.py /path/to/audit.json --fail-on high
```

Use a fresh, trusted report from your configured npm registry. The sample report in `examples/` is synthetic.

## Scope and limitations

Does not discover new vulnerabilities, contact the registry, run npm, or apply fixes. Counts affected package entries, not individual advisory IDs. Accepts npm audit report version 2 only. Invalid reports fail rather than pass. npm audit may send dependency metadata to the registry; review its privacy implications. Exit 1 on packages meeting the threshold, 2 for malformed report.



## Development

```bash
python3 -m unittest discover -s tests -v
```

Reference: [npm audit documentation](https://docs.npmjs.com/cli/commands/npm-audit/).

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Please do not publish real credentials, customer data or sensitive reports in issues.

## License

MIT — see [LICENSE](LICENSE).
