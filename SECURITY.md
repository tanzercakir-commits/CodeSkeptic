# Security policy

## Supported versions

Security fixes apply to the latest published release only.

| Version | Supported |
| --- | --- |
| `v0.4.8` | Yes |
| Earlier published tags (`v0.4.7` and older) | No |
| Unpublished `main`, development branches, and local builds | No |

## Reporting a vulnerability

Report privately to the repository owner through GitHub: [tanzercakir-commits](https://github.com/tanzercakir-commits).

GitHub private vulnerability reporting is not enabled, and a dedicated reporting channel is not configured yet. Do not treat a public issue as a private report.

Include the affected version, a short description, and reproduction steps if you have them.

## What not to file publicly

Do not open a public issue, pull request, discussion, or commit that describes a suspected vulnerability, exploit, proof of concept, or unfixed security defect in CodeSkeptic.

Ordinary analyzer false positives, missed findings on code you scanned, and non-security bugs may still use the public issue templates.

## A clean analyzer run is not a safety proof

A clean CodeSkeptic run is not a safety proof. The analyzer can miss bugs, stay silent on unknown values, and report false positives. Keep compiler warnings, sanitizers, tests, and review in place.
