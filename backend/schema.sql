CREATE SCHEMA IF NOT EXISTS soc;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA soc FROM PUBLIC;
SET search_path TO soc, pg_catalog;

CREATE TABLE IF NOT EXISTS agents (
    id text PRIMARY KEY, hostname text NOT NULL, operating_system text,
    status text NOT NULL DEFAULT 'unknown', last_seen timestamptz, observed_at timestamptz
);
CREATE TABLE IF NOT EXISTS alerts (
    id text PRIMARY KEY, "timestamp" timestamptz NOT NULL,
    agent_id text NOT NULL REFERENCES agents(id), rule_id text NOT NULL,
    description text NOT NULL, level smallint NOT NULL CHECK (level BETWEEN 0 AND 16),
    severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
    source_ip text, event_id text, record_id text, techniques text[] NOT NULL DEFAULT '{}',
    saved_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS alerts_time ON alerts ("timestamp" DESC);
CREATE INDEX IF NOT EXISTS alerts_agent_time ON alerts (agent_id, "timestamp" DESC);
CREATE TABLE IF NOT EXISTS incidents (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alert_id text NOT NULL UNIQUE REFERENCES alerts(id),
    status text NOT NULL DEFAULT 'open' CHECK(status IN ('open','investigating','closed')),
    assigned_to text, investigation_notes text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS investigations (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    incident_id bigint NOT NULL REFERENCES incidents(id),
    notes text NOT NULL, status text NOT NULL CHECK(status IN ('open','investigating','closed')),
    assigned_to text, ai_summary text, recommended_actions text,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS investigations_case ON investigations (incident_id,id);
GRANT USAGE ON SCHEMA soc TO soc_api;
GRANT SELECT, INSERT, UPDATE ON agents, incidents TO soc_api;
GRANT SELECT, INSERT ON alerts, investigations TO soc_api;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA soc TO soc_api;
