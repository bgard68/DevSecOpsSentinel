# Documentation

## Start here

| | |
| --- | --- |
| [getting-started.md](getting-started.md) | Prerequisites, running it, where secrets live |
| [configuration.md](configuration.md) | Every setting, Mock and Live, deployment checklist |
| [credentials.md](credentials.md) | Every key: what it is, how to generate it, where it goes, how to rotate it |

## How it works

| | |
| --- | --- |
| [architecture/README.md](architecture/README.md) | Layers, trust boundaries, deliberate exclusions |
| [architecture/program-flow.md](architecture/program-flow.md) | What happens on a request, backend and frontend |
| [architecture/rules.md](architecture/rules.md) | The eleven detection rules, and how to add one |
| [accepting-findings.md](accepting-findings.md) | Stating that a finding is acceptable, and why it cannot rot |
| [architecture/ai-containment.md](architecture/ai-containment.md) | How the model is prevented from inventing or suppressing a finding, and what that does not cover |

## Engineering

| | |
| --- | --- |
| [maturity.md](maturity.md) | What it is ready for, the three ceilings, and which code has actually been reviewed |
| [engineering-log.md](engineering-log.md) | Defects found after "complete": how each surfaced, what prevents recurrence |
| [ci-cd.md](ci-cd.md) | The four workflows, path-selective builds, releasing |
| [scripts.md](scripts.md) | Every script, what it does, why it exists |
| [../scripts/provision-azure.ps1](../scripts/provision-azure.ps1) | Creates the Azure resources and OIDC federation, without a secret being typed |
| [operations.md](operations.md) | Running it, health endpoints, rotation |
| [deployment/azure.md](deployment/azure.md) | App Service, Key Vault, what degraded looks like |

## Integrations

| | |
| --- | --- |
| [integrations/openai.md](integrations/openai.md) | Optional. Mock is the default |
| [integrations/github-app.md](integrations/github-app.md) | Optional, read-only, allowlisted |

## Security

| | |
| --- | --- |
| [../SECURITY.md](../SECURITY.md) | Policy, trust boundaries, reporting |
| [security/repository-security-policy.md](security/repository-security-policy.md) | Repository governance and residual risks |
| [security/gitleaks.md](security/gitleaks.md) | Secret scanning, and why the hook is not the boundary |
| [security/ai-security-boundaries.md](security/ai-security-boundaries.md) | What the model may and may not do |
| [security/ai-cost-controls.md](security/ai-cost-controls.md) | Explicit opt-in, Mock by default |
| [security/secure-remediation.md](security/secure-remediation.md) | Why patches are previews |
| [security/security-model.md](security/security-model.md) | Threat model summary |
| [history/2026-12-31-security-review.md](history/2026-12-31-security-review.md) | The latest security review: attacks tried, findings, fixes, what remains |

## Decisions

[`adr/`](adr/) records the choices that shaped the design, including why
deterministic rules are authoritative and why the AI is not a source of truth.

## Demonstrating it

| | |
| --- | --- |
| [demo-guide.md](demo-guide.md) | A five-minute walkthrough |
| [portfolio-walkthrough.md](portfolio-walkthrough.md) | Design decisions and discussion points |
| [release-checklist.md](release-checklist.md) | What is verified before a release |

## History

[`history/`](history/) holds point-in-time records: phase acceptance notes,
per-change implementation notes, and the 1.0.0 release notes. Kept because they
show how the project got here, not because they describe how it works now.
