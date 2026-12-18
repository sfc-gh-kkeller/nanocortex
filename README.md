<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <img src="assets/logo-light.svg" alt="nanocortex" width="440">
</picture>

**A complete Snowflake Cortex Agent coding assistant — in one Python file, ~2,700 lines, stdlib only.**

It shows the whole Cortex Agent API end to end: authentication, tool orchestration,
SSE streaming, and the agentic loop pattern.

[![License: MIT](https://img.shields.io/badge/License-MIT-29B5E8.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-0B2A4A.svg)](#requirements)
[![Dependencies: stdlib](https://img.shields.io/badge/dependencies-stdlib%20only-29B5E8.svg)](#requirements)
[![Snowflake Cortex](https://img.shields.io/badge/Snowflake-Cortex%20Agent%20API-11567F.svg)](https://docs.snowflake.com/en/user-guide/snowflake-cortex)

[Quick start](#quick-start) ·
[Features](#features) ·
[Agent identity](#agent-identity) ·
[Restricted Session Scope](#restricted-session-scope) ·
[Query tags](#query-tags) ·
[Reference](#reference)

</div>

---

## Quick start

```bash
git clone https://github.com/sfc-gh-kkeller/nanocortex.git
cd nanocortex
python nanocortex.py -c myconnection
```

That's it — no install step. It reads `~/.snowflake/connections.toml`, the same file the
Snowflake CLI uses. Prefer a managed environment?

| | Command |
|---|---|
| **pixi**, minimal (stdlib only) | `pixi run run -c myconnection` |
| **pixi**, full (snowflake-connector, cryptography) | `pixi run -e full run -c myconnection` |
| **pip**, with optional dependencies | `pip install snowflake-connector-python cryptography` |

> [!TIP]
> No pixi yet? `curl -fsSL https://pixi.sh/install.sh | bash`. The optional
> `snowflake-connector-python` is used for SQL execution when present; nanocortex falls
> back to the REST API without it. `cryptography` is needed for private-key auth.

<details>
<summary><b>Configure a connection</b> — connections.toml, environment variables, startup context</summary>

<br>

**connections.toml**

```toml
# ~/.snowflake/connections.toml

[myconnection]
account = "myorg-myaccount"
user = "myuser"
authenticator = "PROGRAMMATIC_ACCESS_TOKEN"
token_file_path = "~/.snowflake/pat_token"
warehouse = "COMPUTE_WH"
```

```bash
python nanocortex.py -c myconnection
```

**Environment variables**

```bash
export SNOWFLAKE_ACCOUNT="myorg-myaccount"
export SNOWFLAKE_USER="myuser"
export SNOWFLAKE_PAT="your_pat_token"

python nanocortex.py
```

**Start in a specific context**

```bash
python nanocortex.py -c myconnection -d MY_DATABASE -s MY_SCHEMA --role ANALYST
```

</details>

## Features

<table>
<tr>
<td width="50%" valign="top">

**Agent loop**
- **SSE streaming** with full tool execution loop
- **Thinking mode** — streams model reasoning (requires `claude-sonnet-4-6` or `claude-sonnet-4-5`)
- **Self-correction** — reflection mode for automatic error recovery
- **Interrupt & clarify** — `Ctrl+C` to stop and redirect the agent

</td>
<td width="50%" valign="top">

**Tools**
- **Client-side** — `bash`, `read`, `write`, `edit`, `glob`, `grep`, `snowflake_sql_execute`
- **Server-side** — `web_search`
- **Minimal dependencies** — stdlib only; optional `snowflake-connector-python` for SQL execution (falls back to REST API)

</td>
</tr>
<tr>
<td width="50%" valign="top">

**Snowflake access**
- **Multiple auth methods** — PAT, Private Key/JWT, Workload Identity Federation (WIF), External Browser, IS_AGENTIC OAuth
- **Context management** — switch database, schema, role, warehouse on the fly
- **Prompt history** — up/down arrows to navigate previous inputs

</td>
<td width="50%" valign="top">

**Governance**
- **Agent identity** — opt-in, so agent-aware masking policies apply to the agent's sessions ([details](#agent-identity))
- **Restricted Session Scope** — bind every session to a privilege ceiling via OAuth token exchange ([details](#restricted-session-scope))
- **Query tags** — tag every statement for attribution in `QUERY_HISTORY`, changeable mid-session ([details](#query-tags))

</td>
</tr>
</table>

### See it run

```
nanocortex | Snowflake Cortex Agent
Account: myorg-myaccount | User: myuser | claude-sonnet-4-6

Authenticating... done

────────────────────────────────────────────────────────────────────────────────
> what tables are in the sales schema?
────────────────────────────────────────────────────────────────────────────────

⏺ snowflake_sql_execute
  ⎿  SHOW TABLES IN SCHEMA SALES

| name          | rows    |
|---------------|---------|
| ORDERS        | 1234567 |
| CUSTOMERS     | 50000   |
| PRODUCTS      | 2500    |

[reflecting...]

Found 3 tables in the SALES schema: ORDERS (1.2M rows), CUSTOMERS (50K), and PRODUCTS (2.5K).

────────────────────────────────────────────────────────────────────────────────
> ^C
[interrupted]
Clarify or press Enter to stop: only show me the orders table schema
────────────────────────────────────────────────────────────────────────────────

⏺ snowflake_sql_execute
  ⎿  DESCRIBE TABLE SALES.ORDERS
...
```

## Requirements

- Python 3.8+
- Snowflake account with Cortex Agent enabled
- One of: PAT token, private key, WIF credentials, browser auth, or an IS_AGENTIC OAuth integration
- For `--rss`: a PAT or OAuth credential (key-pair and browser logins can't be exchanged)

## Authentication

| Method | Config |
|--------|--------|
| **PAT** | `authenticator = "PROGRAMMATIC_ACCESS_TOKEN"` + `token_file_path` |
| **Private Key** | `private_key_file = "~/.snowflake/rsa_key.p8"` |
| **WIF** | `authenticator = "WIF"` + `wif_provider = "auto"` (or gcp/azure/aws) |
| **Browser** | `authenticator = "EXTERNALBROWSER"` (default fallback) |
| **IS_AGENTIC OAuth** | `agent_identity = "oauth"` + `oauth_client_id` / `oauth_client_secret` — see [Agent Identity](#agent-identity) |

Any of the PAT or OAuth methods can additionally be bound to a
[Restricted Session Scope](#restricted-session-scope) with `--rss`.

---

## Agent identity

Snowflake can mark a session as agent-driven, which masking policies branch on via
`SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED')`. That lets the same user
see masked values when reading through nanocortex and raw values when querying
directly. Off by default — nanocortex sessions are ordinary sessions unless you
opt in.

```bash
python nanocortex.py -c myconnection --agent-identity marker
```

| Mode | Mechanism | `AGENT_TYPE` | Setup needed |
|------|-----------|--------------|--------------|
| `off` (default) | none | `NULL` | none |
| `marker` | presents as `cortex_code_cli` at login | `CORTEX_LITE_AGENT` | none |
| `service_agent` | key-pair JWT as a `TYPE = SERVICE_AGENT` user | `EXTERNAL_AGENT` | create the user |
| `oauth` | authorization code flow against an `IS_AGENTIC = TRUE` integration | `EXTERNAL_AGENT` | create the integration |

> [!WARNING]
> **Caveat on `marker`:** it works by presenting as `cortex_code_cli`, which relies
> on undocumented server-side behavior and could change without notice. It needs no
> account-level setup, which makes it convenient for trying agent-aware policies
> out, but `service_agent` and `oauth` are the supported configurations and the
> right choice for anything you depend on. `APPLICATION` is the sole determinant —
> `CLIENT_APP_ID`, version and `QUERY_TAG` make no difference.

Setup SQL for all three paths, plus an example masking policy, is in
[demo/agentic_masking.sql](demo/agentic_masking.sql).

<details>
<summary><b>Per-connection config and the OAuth login flow</b></summary>

<br>

Set it per connection instead of per invocation:

```toml
[myconnection]
account = "myorg-myaccount"
user = "me@example.com"
agent_identity = "oauth"
oauth_client_id = "..."       # from SYSTEM$SHOW_OAUTH_CLIENT_SECRETS
oauth_client_secret = "..."
oauth_redirect_port = 9000    # must match OAUTH_REDIRECT_URI
agent_role = "ANALYST"        # binds the token to session:role:ANALYST
```

`agent_role` is the part that actually constrains the agent: it scopes the token
at mint time, unlike `--role`, which only switches context after login.

For `oauth`, log in once per token lifetime — the access and refresh tokens are
cached in `$XDG_STATE_HOME/nanocortex/tokens.json` (mode `0600`) and refreshed
automatically:

```bash
python nanocortex.py auth login -c myconnection   # run the browser flow
python nanocortex.py auth status                  # per-connection cache state
python nanocortex.py auth logout -c myconnection  # drop it (--all for every one)
```

Non-interactive runs (piped input, `-p`) never block on a browser — they fail
with a message pointing at `auth login`.

</details>

<details>
<summary><b>Checking what you actually got — <code>/agent</code></b></summary>

<br>

Check what you actually got, any time, with `/agent`. It probes both the Agent API
session and the connector session, since those are separate logins:

```
> /agent
  Requested: oauth
  Agent API session: EXTERNAL_AGENT
    User: ME@EXAMPLE.COM | Role: ANALYST
  Connector session: EXTERNAL_AGENT
    User: ME@EXAMPLE.COM | Role: ANALYST
```

The same line appears at startup whenever a mode is requested, and reads
`not activated` in red if the session did not come back agent-marked — worth
heeding, because it means any masking you expect is not in force.

</details>

---

## Restricted Session Scope

A Restricted Session Scope (RSS) is a privilege ceiling on what the agent can do in
Snowflake. nanocortex applies one from the client side through OAuth token
exchange: it trades your credential for a short-lived token bound to the scope, and
opens every Snowflake session from that token.

```bash
python nanocortex.py -c myconnection --rss SNOWFLAKE\$DATA_READ_WITH_AI --agent-role ANALYST
```

`--rss` takes any of:

| Value | Example |
|-------|---------|
| A predefined scope | `SNOWFLAKE$DATA_READ`, `SNOWFLAKE$DATA_READ_WITH_AI`, `SNOWFLAKE$DATA_READ_PROGRAM_USAGE` |
| A scope object by three-part name | `GOVERNANCE.SCOPES.NANOCORTEX_RO` |
| Inline YAML from a file | `@scope.yaml` (max 8,192 characters) |

Or per connection, with `restricted_session_scope` (or `restricted_session_scope_file`
for YAML), `agent_role`, and `agent_act_sub`; or `SNOWFLAKE_RESTRICTED_SESSION_SCOPE`.

> [!IMPORTANT]
> Set `--agent-role`. Without it, the token uses your default role plus default
> secondary roles, which can include every role granted to you.

Sessions created from the token:

- Run as you, so the ceiling is the intersection of your RBAC and the scope — it never
  grants anything you don't already have.
- Can't change, unset, or escalate the scope from within.
- Are attributed to the agent named by `--act-sub` (default `nanocortex`), so they show
  `AGENT_TYPE = EXTERNAL_AGENT` in `QUERY_HISTORY` and appear in `ACCESS_HISTORY`.
  Don't put secrets or personal data in it.

Both the Agent API session and the connector session use the scoped token —
otherwise SQL run through the connector would get your full privileges. The startup
banner and `/agent` report the scope Snowflake actually applied to each session (via
`SYS_CONTEXT('SNOWFLAKE$SESSION', 'ACTIVE_RESTRICTED_SESSION_SCOPES')`), in red if
none is active.

> [!NOTE]
> Verified against a live account, with an ACCOUNTADMIN user: with the scope limited to
> reading one database, reads inside it succeeded and a read from another database was
> rejected with a "restricted session scope" error — on both the Agent API and the
> connector session. Both sessions reported `IS_AGENT_ACTIVATED = TRUE` and
> `AGENT_TYPE = EXTERNAL_AGENT`.

<details>
<summary><b>Token lifetime and which credentials work</b></summary>

<br>

The token lasts about an hour and has no refresh token, so nanocortex exchanges your
credential again shortly before it expires. That also re-checks your role grants and
the scope's current definition.

**Which credentials work.** Token exchange accepts a PAT or an OAuth access token as
the credential to trade. Key-pair (`SNOWFLAKE_JWT`) and browser SSO connections can't
be used — nanocortex rejects them with an error rather than opening an unscoped
session. With `--agent-identity oauth`, the IS_AGENTIC OAuth token is exchanged.

</details>

### What the scope does and doesn't protect against

The scope bounds what the agent's **SQL** can do. It does not stop a model that
deliberately goes around it, because of how token exchange works: Snowflake doesn't
authenticate the client that calls it, so **anyone holding your credential can
exchange it again for a token with no scope**. Snowflake's guidance is to keep that
credential out of the agent's reach entirely.

nanocortex runs the model and your credential in the same process, on the same disk:

- While an RSS is active, Snowflake credential environment variables (`SNOWFLAKE_PAT`
  and similar) are withheld from the `bash` tool.
- Your PAT in `connections.toml`, any `token_file_path`, and the OAuth cache in
  `~/.local/state/nanocortex/` stay readable by the `read` and `bash` tools. nanocortex
  doesn't try to block those paths, because a denylist on a shell is trivially
  bypassed and would only look like protection.

> [!CAUTION]
> RSS here is a strong guardrail against the agent *accidentally* writing to
> production or reaching beyond its task, and a full audit trail of what it did. It is
> not containment against a model that's been prompt-injected into exfiltrating your
> credential. For that, run the exchange in a separate trusted process the agent can't
> reach, and hand the agent only the scoped token.

> [!WARNING]
> **Temporary tables are not blocked.** In testing, `CREATE TEMPORARY TABLE` succeeded
> under a read-only scope that granted no `data write`, on both the Agent API and
> connector sessions. Temporary tables vanish with the session and aren't visible to
> other sessions, so this doesn't touch persistent data, but a read-only scope isn't
> strictly read-only. This isn't mentioned in the RSS documentation; treat it as
> observed behavior that may change.

---

## Query tags

A query tag labels every statement a session runs, so you can attribute queries — for
example to a project, a ticket, or the end user a request came from — in
`QUERY_HISTORY` and `QUERY_ATTRIBUTION_HISTORY`. Set one at startup, and nanocortex
applies it to both its Agent API session and its connector session:

```bash
python nanocortex.py -c myconnection --query-tag '{"app":"nanocortex","ticket":"SEC-142"}'
```

Or per connection with `query_tag = "..."` in `connections.toml`, or with
`SNOWFLAKE_QUERY_TAG`. JSON is a good choice, since you can query it back with
`PARSE_JSON(query_tag)`. The limit is 2,000 characters.

Change it mid-session with `/tag`:

```
> /tag {"app":"nanocortex","ticket":"SEC-150"}
⏺ Query tag: {"app":"nanocortex","ticket":"SEC-150"} (rest, connector session)
> /tag            # show the current tag
> /tag off        # clear it
```

Find tagged queries afterwards:

```sql
SELECT start_time, query_tag, query_text
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE PARSE_JSON(query_tag):ticket::STRING = 'SEC-142'
ORDER BY start_time DESC;
```

> [!NOTE]
> Verified against a live account: the startup tag, and a tag changed with `/tag`, were
> recorded on statements from both sessions, including under a Restricted Session Scope
> and on SQL the agent ran through `snowflake_sql_execute`. In that run Snowflake had
> nanocortex execute the tool client-side, on its own tagged session. Whether a tag
> reaches SQL that Snowflake executes server-side wasn't observed.

> [!WARNING]
> **A query tag is attribution, not a control.** Any SQL in the session can overwrite it
> with `ALTER SESSION SET QUERY_TAG`, and no policy can read it, so don't use it to
> decide who sees what. It also lands in `ACCOUNT_USAGE` views with long retention and
> broad read access — prefer opaque identifiers to emails or other personal data.

---

## How it works

```mermaid
flowchart LR
    A["Authenticate"] --> B["Send message via agent:run"]
    B --> C["Process events"]
    C --> D{"Tool call?"}
    D -->|"yes"| E["Execute tool locally"]
    E -->|"tool result"| B
    D -->|"no"| F["Reflect"]
    F --> G["Answer"]
```

1. **Authenticate** — Get session token via PAT, JWT, WIF, browser, or OAuth. With `--rss`,
   first exchange the credential at `/oauth/token` for a token bound to the scope, and open
   every session from that
2. **Send message** — POST to `/api/v2/cortex/agent:run` with SSE streaming
3. **Process events** — Handle `response.text.delta`, `response.tool_use`, `response.tool_result`
4. **Execute tools** — Run client-side tools locally, collect results
5. **Continue loop** — Send tool results back until no more tool calls
6. **Reflect** — Optionally review output and self-correct errors

---

## Reference

### Commands

| Command | Description |
|---------|-------------|
| `/c` | Clear conversation history |
| `/clear-context`, `/cc` | Clear conversation and reset system prompt |
| `/clear-history`, `/ch` | Clear prompt history |
| `/reflect`, `/r` | Toggle self-correction mode |
| `/db <name>` | Switch database |
| `/schema <name>` | Switch schema |
| `/role <name>` | Switch role |
| `/wh <name>` | Switch warehouse |
| `/agent` | Show agent identity and active scope for both sessions |
| `/tag [value\|off]` | Show, set, or clear the query tag on both sessions |
| `/model` | Change model |
| `/q`, `exit` | Quit |

### CLI options

```
-c, --connection         Connection name from connections.toml (default connection if omitted)
-l, --list-connections   List available connections and exit
-m, --model              Model to use (default: auto)
-d, --database           Database to USE at startup
-s, --schema             Schema to USE at startup
-r, --role               Role to USE at startup
-w, --warehouse          Warehouse to USE at startup
-p, --prompt             Run a single prompt and exit (non-interactive)
--no-reflect             Disable self-correction mode
--agent-identity         off | marker | service_agent | oauth (default: off)
--agent-role             Role to bind an OAuth or RSS token to
--rss                    Restricted Session Scope: predefined, DB.SCHEMA.SCOPE, or @file.yaml
--act-sub                Agent identifier for RSS sessions (default: nanocortex)
--query-tag              QUERY_TAG for every statement in both sessions (max 2,000 chars)
```

Environment variables: `SNOWFLAKE_ACCOUNT`, `SNOWFLAKE_USER`, `SNOWFLAKE_PAT`,
`SNOWFLAKE_WAREHOUSE`, `SNOWFLAKE_AGENT_IDENTITY`, `SNOWFLAKE_RESTRICTED_SESSION_SCOPE`,
`SNOWFLAKE_QUERY_TAG`, and `NANOCORTEX_TOKEN_CACHE` (OAuth token cache path).

Subcommand: `nanocortex.py auth <login|status|logout>` — see
[Agent Identity](#agent-identity).

### Tools

| Tool | Runs | Description |
|------|------|-------------|
| `bash` | client-side | Run shell commands |
| `read` | client-side | Read file with line numbers |
| `write` | client-side | Write content to file |
| `edit` | client-side | Replace text in file |
| `glob` | client-side | Find files by pattern |
| `grep` | client-side | Search files for regex |
| `snowflake_sql_execute` | client-side | Execute SQL via connector or REST API |
| `web_search` | server-side (Snowflake) | Search the web for current information |

### Resources

- [Snowflake Cortex Documentation](https://docs.snowflake.com/en/user-guide/snowflake-cortex)
- [Programmatic Access Tokens](https://docs.snowflake.com/en/user-guide/admin-pat)
- [Restricted Session Scope for agents](https://docs.snowflake.com/en/user-guide/restricted-session-scope)
- [OAuth token exchange for agent delegation](https://docs.snowflake.com/en/user-guide/oauth-token-exchange)

---

<div align="center">

<img src="assets/logo-mark.svg" alt="" width="40">

MIT licensed

</div>
