# Security policy

## Reporting a vulnerability

Please report security issues privately through GitHub's **Report a vulnerability** button on the Security tab of this repository, not in a public issue. You should get a reply within a few days.

## Notes

- All credentials, keys, card numbers and IBANs in `examples/` and `tests/` are fake or published test values (for example the Stripe-style key in `unsafe.workflow.json` and the `4111 1111 1111 1111` test card). They exist so the detectors have something to catch.
- agent-guard has one runtime dependency (`yaml`). Dependabot keeps it and the GitHub Actions up to date.
- See "What it does not do" in the README for the limits of the detectors.
