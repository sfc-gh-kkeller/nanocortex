-- ===========================================================================
-- Agent-aware masking policies for nanocortex
--
-- Snowflake can tell whether a session is driven by an AI agent:
--
--   SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED')  -> 'TRUE' / 'FALSE'
--   SYS_CONTEXT('SNOWFLAKE$CURRENT', 'AGENT_TYPE')          -> see below
--
-- A masking policy can branch on that, so the same user reading the same column
-- through an agent sees masked values, while reading it directly does not. Run
-- the sections you need; each is independent.
--
-- AGENT_TYPE values:
--   CORTEX_LITE_AGENT  Cortex Code / anything presenting as cortex_code_cli
--   CORTEX_AGENT       named Cortex Agents
--   EXTERNAL_AGENT     SERVICE_AGENT users and IS_AGENTIC OAuth sessions
--
-- Replace `demo` throughout with a database you already have, and COMPUTE_WH
-- with your warehouse. Teardown is at the bottom.
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- 1. The masking policy
-- ---------------------------------------------------------------------------
-- Masks for any agent session; unmasked for a direct human session. Add a role
-- carve-out if some agent principal is allowed to see raw values.

CREATE SCHEMA IF NOT EXISTS demo.agentic;

CREATE OR REPLACE MASKING POLICY demo.agentic.mask_from_agents AS
    (val STRING) RETURNS STRING ->
    CASE
        -- Escape hatch: an explicitly trusted role bypasses masking even when
        -- driven by an agent. Drop this branch for no bypass at all.
        WHEN CURRENT_ROLE() IN ('AGENT_UNMASKED') THEN val
        WHEN SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED') = 'TRUE'
            THEN CASE
                WHEN val IS NULL OR LENGTH(val) <= 2 THEN '***'
                ELSE LEFT(val, 2) || REPEAT('*', LEAST(LENGTH(val) - 2, 10))
            END
        ELSE val
    END;

-- Narrower variant: only mask for externally-driven agents, leaving first-party
-- Cortex surfaces unmasked.
CREATE OR REPLACE MASKING POLICY demo.agentic.mask_from_external_agents AS
    (val STRING) RETURNS STRING ->
    CASE
        WHEN SYS_CONTEXT('SNOWFLAKE$CURRENT', 'AGENT_TYPE') = 'EXTERNAL_AGENT'
            THEN '***'
        ELSE val
    END;

-- ---------------------------------------------------------------------------
-- 2. Apply it
-- ---------------------------------------------------------------------------

CREATE OR REPLACE TABLE demo.agentic.customers (
    id     NUMBER,
    name   STRING,
    email  STRING
);

INSERT INTO demo.agentic.customers VALUES
    (1, 'Alice Nguyen', 'alice@example.com'),
    (2, 'Bob Okafor',   'bob@example.com');

ALTER TABLE demo.agentic.customers
    MODIFY COLUMN email SET MASKING POLICY demo.agentic.mask_from_agents;

-- ---------------------------------------------------------------------------
-- 3. Path B - SERVICE_AGENT user (AGENT_TYPE = EXTERNAL_AGENT)
-- ---------------------------------------------------------------------------
-- A SERVICE_AGENT user is agent-activated on every session with no client-side
-- opt-in, which makes it the sturdiest of the three paths. Authenticate with
-- key-pair JWT, which nanocortex already supports.
--
--   openssl genrsa 2048 | openssl pkcs8 -topk8 -inform PEM -out agent.p8 -nocrypt
--   openssl rsa -in agent.p8 -pubout -out agent.pub

CREATE USER IF NOT EXISTS nanocortex_agent
    TYPE = SERVICE_AGENT
    RSA_PUBLIC_KEY = '<paste the body of agent.pub, no BEGIN/END lines>'
    DEFAULT_WAREHOUSE = 'COMPUTE_WH'
    COMMENT = 'nanocortex agent identity';

CREATE ROLE IF NOT EXISTS nanocortex_agent_role;
GRANT ROLE nanocortex_agent_role TO USER nanocortex_agent;
GRANT USAGE ON WAREHOUSE COMPUTE_WH TO ROLE nanocortex_agent_role;
GRANT USAGE ON DATABASE demo TO ROLE nanocortex_agent_role;
GRANT USAGE ON SCHEMA demo.agentic TO ROLE nanocortex_agent_role;
GRANT SELECT ON ALL TABLES IN SCHEMA demo.agentic TO ROLE nanocortex_agent_role;

-- connections.toml:
--   [nanocortex_agent]
--   account = "myorg-myaccount"
--   user = "nanocortex_agent"
--   authenticator = "SNOWFLAKE_JWT"
--   private_key_file = "~/.snowflake/agent.p8"
--   warehouse = "COMPUTE_WH"
--   agent_identity = "service_agent"
--
--   nanocortex.py -c nanocortex_agent

-- ---------------------------------------------------------------------------
-- 4. Path C - IS_AGENTIC OAuth (AGENT_TYPE = EXTERNAL_AGENT)
-- ---------------------------------------------------------------------------
-- Keeps the human's identity and role but marks their queries agentic. Use when
-- you want the audit trail to name the person, not a service account.

CREATE OR REPLACE SECURITY INTEGRATION nanocortex_agent_oauth
    TYPE = OAUTH
    OAUTH_CLIENT = CUSTOM
    OAUTH_CLIENT_TYPE = 'CONFIDENTIAL'
    OAUTH_REDIRECT_URI = 'http://localhost:9000/callback'
    OAUTH_ISSUE_REFRESH_TOKENS = TRUE
    OAUTH_REFRESH_TOKEN_VALIDITY = 86400
    IS_AGENTIC = TRUE
    ENABLED = TRUE;

-- Fetch the client credentials for connections.toml:
SELECT SYSTEM$SHOW_OAUTH_CLIENT_SECRETS('NANOCORTEX_AGENT_OAUTH');

-- connections.toml:
--   [myconnection]
--   account = "myorg-myaccount"
--   user = "me@example.com"
--   warehouse = "COMPUTE_WH"
--   agent_identity = "oauth"
--   oauth_client_id = "<OAUTH_CLIENT_ID>"
--   oauth_client_secret = "<OAUTH_CLIENT_SECRET>"
--   oauth_redirect_port = 9000
--   agent_role = "ANALYST"          # token bound to session:role:ANALYST
--
--   nanocortex.py auth login -c myconnection
--   nanocortex.py -c myconnection

-- ---------------------------------------------------------------------------
-- 5. Verify
-- ---------------------------------------------------------------------------
-- Run as a human session, then again through nanocortex with an agent identity.
-- The email column should differ; is_agent_activated explains why.

SELECT SYS_CONTEXT('SNOWFLAKE$CURRENT', 'IS_AGENT_ACTIVATED') AS is_agent_activated,
       SYS_CONTEXT('SNOWFLAKE$CURRENT', 'AGENT_TYPE')         AS agent_type,
       CURRENT_USER()                                         AS current_user,
       CURRENT_ROLE()                                         AS current_role;

SELECT id, name, email FROM demo.agentic.customers ORDER BY id;

-- Which sessions were agent-driven, after the fact:
SELECT start_time, user_name, role_name, agent_type, query_text
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE agent_type IS NOT NULL
  AND start_time > DATEADD(hour, -24, CURRENT_TIMESTAMP())
ORDER BY start_time DESC
LIMIT 50;

-- ---------------------------------------------------------------------------
-- 6. Teardown
-- ---------------------------------------------------------------------------
-- ALTER TABLE demo.agentic.customers MODIFY COLUMN email UNSET MASKING POLICY;
-- DROP MASKING POLICY IF EXISTS demo.agentic.mask_from_agents;
-- DROP MASKING POLICY IF EXISTS demo.agentic.mask_from_external_agents;
-- DROP TABLE IF EXISTS demo.agentic.customers;
-- DROP SECURITY INTEGRATION IF EXISTS nanocortex_agent_oauth;
-- DROP USER IF EXISTS nanocortex_agent;
-- DROP ROLE IF EXISTS nanocortex_agent_role;
