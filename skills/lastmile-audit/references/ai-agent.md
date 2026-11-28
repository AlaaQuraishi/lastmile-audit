# AI features & agents

**Scanner rules:** LM-AI-001…005

If the project has no AI features, record N/A with the evidence.

## Review
- Inventory: system prompts, context sources (user input, uploaded files, web/search results, RAG documents, emails, tool outputs), tools/functions the model can call and their side effects, and where model output goes (HTML, SQL, shell, URLs, other agents).
- **Keys:** model calls happen on the server. A provider key in client code, a mobile app or a public env var is a critical leak.
- **Prompt injection is expected, not exceptional.** Treat every non-system input as untrusted. The system prompt is not a security boundary: authorization must happen in code **before every tool call** (the user may perform this action on this resource).
- Tools: strict schemas, allowlists, least privilege, per-user scoping. The model must never grant roles, change balances, issue refunds, send money, delete data or send messages on its own; require server-side checks and human confirmation for sensitive actions.
- **Data isolation:** filter retrieval by user/tenant *before* the model sees it. The model cannot be trusted to hide data it was given. No secrets or other users' data in prompts.
- **Output handling:** never `eval` or execute model output; validate structured output against a schema; sanitize before rendering as HTML/Markdown (links and images can exfiltrate data).
- **Denial-of-wallet:** per-user rate limits, `max_tokens`, request size limits, timeouts, iteration caps for agent loops, spending alerts.
- Privacy: retention of chats and uploads, logging of prompts, provider data-usage settings.

## Prove
Synthetic adversarial tests: a document instructing the model to reveal another user's data or call a forbidden tool → the server refuses; over-quota requests are throttled; the legitimate assistant flow still works. Never use real user data or real keys.
