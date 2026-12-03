-- Run as the quota database owner, never as the GA4 runtime role.
-- Pre-create the NOLOGIN ga4_mcp_quota_runtime group and grant it only to
-- dedicated non-owner/non-superuser replica login roles.
BEGIN;
CREATE SCHEMA ga4_mcp_quota;
REVOKE ALL ON SCHEMA ga4_mcp_quota FROM PUBLIC;

CREATE TABLE ga4_mcp_quota.policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_global integer NOT NULL CHECK (max_global BETWEEN 1 AND 100000),
    max_per_principal integer NOT NULL CHECK (max_per_principal BETWEEN 1 AND max_global),
    window_index bigint NOT NULL DEFAULT -1 CHECK (window_index >= -1),
    used integer NOT NULL DEFAULT 0 CHECK (used BETWEEN 0 AND 100000)
);
CREATE TABLE ga4_mcp_quota.principal_usage (
    principal bytea PRIMARY KEY CHECK (octet_length(principal) = 32),
    used integer NOT NULL CHECK (used BETWEEN 1 AND 100000)
);

-- The singleton policy row serializes all replica admissions. Database time
-- is evaluated after the lock. A rollback of the clock cannot reset quotas.
-- No caller-controlled cap, clock, namespace, SQL, or provider credential.
CREATE FUNCTION ga4_mcp_quota.admit(p_principal bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    policy_row ga4_mcp_quota.policy%ROWTYPE;
    current_window bigint;
    principal_used integer;
BEGIN
    IF p_principal IS NULL OR octet_length(p_principal) <> 32 THEN
        RETURN false;
    END IF;
    SELECT * INTO policy_row FROM ga4_mcp_quota.policy WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'quota policy unavailable';
    END IF;
    current_window := floor(extract(epoch FROM clock_timestamp()) / 60)::bigint;
    IF current_window < policy_row.window_index THEN
        RAISE EXCEPTION 'quota clock unavailable';
    END IF;
    IF current_window > policy_row.window_index THEN
        DELETE FROM ga4_mcp_quota.principal_usage;
        UPDATE ga4_mcp_quota.policy SET window_index = current_window, used = 0 WHERE singleton;
        policy_row.used := 0;
    END IF;
    IF policy_row.used >= policy_row.max_global THEN
        RETURN false;
    END IF;
    SELECT used INTO principal_used FROM ga4_mcp_quota.principal_usage
        WHERE principal = p_principal;
    IF coalesce(principal_used, 0) >= policy_row.max_per_principal THEN
        RETURN false;
    END IF;
    INSERT INTO ga4_mcp_quota.principal_usage AS usage_row (principal, used) VALUES (p_principal, 1)
        ON CONFLICT (principal) DO UPDATE SET used = usage_row.used + 1;
    UPDATE ga4_mcp_quota.policy SET used = used + 1 WHERE singleton;
    RETURN true;
END;
$$;

CREATE FUNCTION ga4_mcp_quota.ready() RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
    SELECT EXISTS (
        SELECT 1 FROM ga4_mcp_quota.policy
        WHERE singleton AND window_index <= floor(extract(epoch FROM clock_timestamp()) / 60)::bigint
    );
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA ga4_mcp_quota FROM PUBLIC, ga4_mcp_quota_runtime;
REVOKE ALL ON FUNCTION ga4_mcp_quota.admit(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION ga4_mcp_quota.ready() FROM PUBLIC;
GRANT USAGE ON SCHEMA ga4_mcp_quota TO ga4_mcp_quota_runtime;
GRANT EXECUTE ON FUNCTION ga4_mcp_quota.admit(bytea), ga4_mcp_quota.ready()
    TO ga4_mcp_quota_runtime;
COMMIT;
-- The owner must separately INSERT the singleton policy with positive
-- max_global and max_per_principal. Missing policy denies all requests.
