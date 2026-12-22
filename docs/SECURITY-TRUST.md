# Security and trust evidence

Last reviewed: 2026-12-22.

This page is an evidence index, not a certification. Automated checks, badges, and tool outputs describe observed posture and do not prove that software is vulnerability-free.

- [Security policy](../SECURITY.md) and [threat model](../THREAT_MODEL.md)
- [Contribution process](../CONTRIBUTING.md), [code of conduct](../CODE_OF_CONDUCT.md), [governance](../GOVERNANCE.md), [maintainers](../MAINTAINERS.md), and [support](../SUPPORT.md)
- Machine-readable repository posture: [security-insights.yml](../security-insights.yml)
- CI tests Python 3.10 through 3.13 with `compileall`, `ruff`, and `pytest`.
- CodeQL, dependency review, Dependabot, OpenSSF Scorecard, Dependabot alerts, Secret Protection, and Push protection are enabled.
- Third-party actions are pinned to immutable commit SHAs with version comments.

Live automated OpenSSF Scorecard results for `main` are published on the [official Scorecard viewer](https://scorecard.dev/viewer/?uri=github.com/gexiro-global/patch-gate). OpenSSF Best Practices Passing status is recorded at [project #18529](https://www.bestpractices.dev/projects/18529). No SLSA level claim is made without separate completion and verification.
