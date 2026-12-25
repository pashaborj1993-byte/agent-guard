# Changelog

## Unreleased

### Added

- **Containment & egress checks.** New `agent-guard review <policy> <targets...>` command: an offline, static review of agent manifests (agent-guard, OpenAI-style or MCP-style tool lists) and n8n workflow exports against the policy. It reports authorized vs. actually reachable hosts, human approval gates (present / conditional / missing), budget limits and the sandbox requirement, and exits `1` on any finding at or above `--fail-on` (default `critical`). `--json` gives a machine-readable report.
- Rules `EGRESS001`–`EGRESS004`, `APPROVAL001`–`APPROVAL003`, `BUDGET001`–`BUDGET002`, `LOOP001`, `SANDBOX001`, each with a severity, explanation and fix suggestion.
- Policy fields, all optional:
  - `network.egress` (`allow_internet`, default `false`; `allowed_hosts`, deny by default; a plain host list is accepted as shorthand).
  - `containment` (`sandbox_required`, `max_steps`, `max_cost_eur`, `require_human_approval_for`: `external_writes`, `payments`, `email_sends`; all three by default).
  - Grouped `tools.allowed` / `tools.denied` form, equivalent to the existing per-tool mapping with the same argument rules.
- Runtime: when a policy declares `network.egress`, URLs in tool arguments to other hosts are denied (`EGRESS_HOST`); `containment.max_steps` tightens the step budget; `containment.max_cost_eur` is enforced against `usage.cost_eur` (`BUDGET_COST_EUR`).
- `kind: review` fixtures for `agent-guard check` (`verdict`, `fail_on`, `rules`, `no_rules`), and `examples/containment` with the reference scenarios. CI runs a passing and a must-fail review.
- 36 new tests (82 in total); every new rule has a passing and a failing case.

### Unchanged

- Existing policy files, fixtures and commands behave as before. Policies without the new blocks get no new runtime denials; `review` treats a missing `network` block as "no egress allowed".
- The review is static and offline. It does not run agents or call any model, and no live multi-LLM review is part of this change or its tests.
