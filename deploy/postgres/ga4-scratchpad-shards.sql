-- Run once as the existing quota schema owner, after ga4-read-quota.sql.
BEGIN;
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
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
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
$$;

CREATE FUNCTION ga4_mcp_quota.scratchpad_shard_ready(
    p_shard integer, p_shards integer, p_local integer, p_principal integer, p_ttl integer
) RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS $$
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
$$;

REVOKE ALL ON ga4_mcp_quota.scratchpad_policy FROM PUBLIC, ga4_mcp_quota_runtime;
REVOKE ALL ON FUNCTION ga4_mcp_quota.claim_scratchpad_shard(integer, integer, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION ga4_mcp_quota.scratchpad_shard_ready(integer, integer, integer, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ga4_mcp_quota.claim_scratchpad_shard(integer, integer, integer, integer),
    ga4_mcp_quota.scratchpad_shard_ready(integer, integer, integer, integer, integer)
    TO ga4_mcp_quota_runtime;
COMMIT;
