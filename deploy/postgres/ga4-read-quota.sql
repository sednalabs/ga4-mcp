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
-- Optional hosted scratchpad routing policy. No row means no hosted shards.
-- The operator must drain all hosted replicas before changing this policy.
CREATE TABLE ga4_mcp_quota.scratchpad_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    shards integer NOT NULL CHECK (shards BETWEEN 1 AND 64),
    max_global integer NOT NULL CHECK (max_global BETWEEN shards AND 100000),
    max_per_principal integer NOT NULL CHECK (max_per_principal BETWEEN 1 AND max_global / shards),
    ttl_seconds integer NOT NULL CHECK (ttl_seconds BETWEEN 1 AND 900)
);

-- The fixed partition gives each shard floor(global/shards) slots, plus one
-- for the first remainder shards. Runtime configuration cannot enlarge it.
CREATE FUNCTION ga4_mcp_quota.claim_scratchpad_shard(
    p_shard integer, p_local integer, p_principal integer, p_ttl integer
) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $
DECLARE
    p ga4_mcp_quota.scratchpad_policy%ROWTYPE;
BEGIN
    SELECT * INTO p FROM ga4_mcp_quota.scratchpad_policy WHERE singleton;
    IF NOT FOUND OR p_shard IS NULL OR p_shard < 0 OR p_shard >= p.shards
        OR p_local IS DISTINCT FROM (p.max_global / p.shards
            + CASE WHEN p_shard < p.max_global % p.shards THEN 1 ELSE 0 END)
        OR p_principal IS DISTINCT FROM p.max_per_principal
        OR p_ttl IS DISTINCT FROM p.ttl_seconds THEN
        RETURN 0;
    END IF;
    -- A connection may own only one shard and cannot acquire reentrantly.
    IF EXISTS (SELECT 1 FROM pg_catalog.pg_locks
        WHERE locktype = 'advisory' AND pid = pg_backend_pid()
            AND classid = 1195455571::oid AND objsubid = 2 AND granted) THEN
        RETURN 0;
    END IF;
    IF NOT pg_try_advisory_lock(1195455571, p_shard) THEN
        RETURN 0;
    END IF;
    RETURN p.shards;
END;
$;

CREATE FUNCTION ga4_mcp_quota.scratchpad_shard_ready(
    p_shard integer, p_shards integer, p_local integer, p_principal integer, p_ttl integer
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $
    SELECT EXISTS (
        SELECT 1 FROM ga4_mcp_quota.scratchpad_policy p
        WHERE p.singleton AND p.shards = p_shards
            AND p_shard >= 0 AND p_shard < p.shards
            AND p_local = p.max_global / p.shards
                + CASE WHEN p_shard < p.max_global % p.shards THEN 1 ELSE 0 END
            AND p_principal = p.max_per_principal AND p_ttl = p.ttl_seconds
            AND EXISTS (SELECT 1 FROM pg_catalog.pg_locks
                WHERE locktype = 'advisory' AND pid = pg_backend_pid()
                    AND classid = 1195455571::oid AND objid = p_shard::oid
                    AND objsubid = 2 AND granted AND mode = 'ExclusiveLock')
    );
$;

REVOKE ALL ON ga4_mcp_quota.scratchpad_policy FROM PUBLIC, ga4_mcp_quota_runtime;
REVOKE ALL ON FUNCTION ga4_mcp_quota.claim_scratchpad_shard(integer, integer, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION ga4_mcp_quota.scratchpad_shard_ready(integer, integer, integer, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ga4_mcp_quota.claim_scratchpad_shard(integer, integer, integer, integer),
    ga4_mcp_quota.scratchpad_shard_ready(integer, integer, integer, integer, integer)
    TO ga4_mcp_quota_runtime;
COMMIT;
-- The owner must separately INSERT the singleton policy with positive
-- max_global and max_per_principal. Missing policy denies all requests.
