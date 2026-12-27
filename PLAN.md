# OneAuth — refined plan

(Refined from the original 5-phase, 30-integration pitch after checking the
current competitive landscape — see `VALIDATION.md`.)

## What changed from the original plan

| Original | Refined | Why |
|---|---|---|
| 30 named platforms, Phase 1–5 roadmap | 1 connector (GitHub) shipped, working | Prove the loop before scaling adapters — and the "universal adapter" layer is becoming spec-standard, not proprietary |
| 5 integration methods (MCP, REST, OAuth, SDK, adapters) | 1 method (MCP + OAuth 2.1), done to spec | MCP's 2026-07-28 spec already mandates OAuth 2.1 + PKCE + DCR + resource metadata — building anything less is building incompatibility, not differentiation |
| "Agent Control Center" as the differentiator | Deferred | Overlaps almost exactly with Auth0 Token Vault / WorkOS dashboard; not a wedge for a first build |
| Monorepo with `integrations/` for 30 platforms | `src/connectors/<name>.js`, one file per connector, same shape | Same extensibility goal, scoped to what's actually been validated |

## If you want to keep going after the MVP

Order of operations, each step gated on the previous one actually getting
used by someone who isn't you:

1. **Ship the GitHub-only MVP** (this repo) to 2–3 real users (could be
   your own tooling — ContextOS, n8n flows, or Vibe Prospecting workflows
   already in your stack). Confirm: does anyone actually want an
   MCP-reachable, vaulted version of a connector they already have?
2. **Add a second connector only if the first gets used.** Candidates
   worth checking for a gap the big players haven't filled: niche
   verticals (sports-data APIs relevant to ChalkPicks, local-business
   tools relevant to OC Wash & Tint) rather than more general-purpose
   consumer SaaS, where Composio/Auth0/WorkOS already have breadth.
3. **Add real user accounts + refresh tokens + revoke UI** once there's
   more than one user to isolate.
4. **Only then** consider packaging this as something others install —
   and at that point, decide explicitly whether you're competing with
   Auth0/WorkOS/Composio (hard, capital-intensive) or building a thin,
   opinionated layer on top of one of them for a specific niche (faster,
   cheaper, more realistic for a solo build).

## Explicitly not doing right now

- No multi-platform adapter sprint.
- No investor-style roadmap with phases 1–5 until step 1 above has a real
  answer.
- No "Agent Control Center" UI — not worth building until there's more
  than one connector and more than one user to manage.
