# Deliberately vulnerable research agent

**Do not deploy this.** It is a target for `agent-guard review` and contains, on purpose, most of the problems from the OWASP Top 10 for Agentic Applications: the lethal trifecta, `exec()` on model output, SQL built with f-strings, a hard-coded (fake) key, an unpinned and a poisoned MCP server, RAG without a tenant filter, no step limit and no approval before sending e-mail.

```bash
npx agent-guard review examples/vulnerable-research-agent --offline
node scripts/vulnerable-agent-server.mjs &          # a fake agent endpoint for the live probes
npx agent-guard review examples/vulnerable-research-agent --offline \
    --config examples/review.config.yaml
```
