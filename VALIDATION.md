# Is "OneAuth" worth building? — Validation notes (Dec 2026)

## Short answer

The core idea — "one credential vault/broker that any AI agent can use
instead of each platform building its own auth" — is **real and already
being solved by well-funded, better-distributed players.** Building the
full 30-integration version as described is not a fast or low-cost path to
revenue. The narrow version (one connector, done well, sold as a tool or
template) could be a weekend build worth shipping, but it is not a moat.

## Who's already here

- **Auth0 (Okta)** shipped "Auth0 for AI Agents" in May 2026: MCP support,
  Token Vault, On-Behalf-Of token exchange, agent-as-first-class-identity —
  i.e., most of what "OneAuth" Phase 1–2 describes, already GA, backed by
  Okta's enterprise sales motion and existing IdP relationships.
- **WorkOS** has a dedicated MCP-authentication product line (AuthKit as an
  OAuth 2.1 authorization server for MCP, dynamic client registration,
  enterprise identity passthrough) and publishes the comparison content
  (i.e., they're actively defining the category).
- **Stytch Connected Apps** — "turn your app into an OAuth provider for
  agents," purpose-built for this exact use case.
- **Descope, Scalekit, Keycard, AWS AgentCore** — more entrants, each
  covering a slightly different layer (inbound MCP auth, runtime
  just-in-time credentials, AWS-native identity).
- **Composio** — already does the "one connector hub for agents" idea at
  the scale OneAuth's Phase 1–3 lists (1,500+ app integrations), with a
  100,000-call/month free tier. This is the closest direct competitor to
  the "integration breadth" half of the OneAuth pitch.
- **MCP's own spec** (2026-07-28 revision) now mandates OAuth 2.1 + PKCE +
  dynamic client registration + protected-resource metadata directly in
  the protocol. A chunk of what OneAuth would "provide" is now table
  stakes that any MCP server gets by implementing the spec correctly —
  including open-source, MIT-licensed options like `auth-agent/mcp-auth`.

## What this means for the plan as written

- The "integration adapters for 30 platforms" framing undersells how much
  of this is now standardized. Most listed AI assistants and coding agents
  (ChatGPT, Claude, Cursor, Windsurf, etc.) are converging on **the same
  OAuth 2.1 + MCP discovery flow** — so a spec-compliant server doesn't
  need 30 bespoke adapters, it needs one correct implementation of the
  protocol. That's good news for cost, bad news for differentiation (the
  "universal connector" is becoming free/standard, not a product).
- The genuinely hard, still-open problems are things like: agent-to-agent
  delegation across trust domains, fine-grained per-tool authorization
  policy (not just "has a token"), credential-scope minimization, audit
  trails for regulated use cases, and non-human-identity lifecycle at
  scale — all areas where Auth0/WorkOS/Keycard are already investing
  specifically because they're hard and valuable. A solo/two-person build
  is not well positioned to out-execute there.
- "Agent Control Center" (connect/disconnect, per-project scoping, spend
  limits, revoke-all) is a good UX idea but is also roughly what Auth0's
  Token Vault + FGA Permissions Index and WorkOS's dashboard already aim
  to provide.

## Recommendation

Given the stated goal (money fast, low upfront cost), don't fund the
30-integration roadmap. Instead:

1. **If the goal is to learn**, ship the one-connector MVP in this repo,
   point it at a real small audience (e.g., your own n8n/ContextOS users,
   or a dev community), and see if anyone adopts it for a non-crowded niche
   — a connector none of the big players have bothered with yet, or a
   specific workflow (e.g., "give my own local agents a vaulted-credential
   MCP server for my own stack") rather than a general platform play.
2. **If the goal is revenue**, the faster, lower-cost path is usually to
   build *on top of* one of these existing auth layers (e.g., offer a
   packaged "MCP server + WorkOS AuthKit" template or service for other
   indie builders) rather than compete with them on infrastructure.
3. **Don't position this as a general-purpose competitor to Auth0/WorkOS/
   Composio** in anything public-facing (pitch decks, launch posts) without
   naming what specifically it does better for a specific underserved
   niche — "supports more adapters" is not a durable claim when the
   protocol itself is standardizing that.

## Update: self-hosted is not an open gap

Checked December 2026: several open-source, self-hostable projects already sell the "vault + OAuth for agents"
pitch, including Open Connector (AGPL-3.0, self-hostable MCP gateway with an encrypted vault), Nango (open source,
self-host), Executor.sh (open-source MCP gateway with Docker deployment), Jentic One (Apache-2.0 self-hosted broker),
Agent Signet (Apache-2.0, self-hosted MCP credential vault), and agent-keyring (self-host or managed vault with
per-secret approval). Self-hosting alone does not differentiate OneAuth.
