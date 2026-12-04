-- Contained native OAuth qualification; no production startup activation.
-- Run as owner. Grant the NOLOGIN ga4_mcp_oauth_runtime group only to the
-- dedicated, non-owner, non-superuser native custody replica login roles.
BEGIN;
CREATE SCHEMA ga4_mcp_oauth;
REVOKE ALL ON SCHEMA ga4_mcp_oauth FROM PUBLIC;
CREATE TABLE ga4_mcp_oauth.policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    max_grants integer NOT NULL CHECK (max_grants BETWEEN 1 AND 4096),
    last_observed bigint NOT NULL DEFAULT 0 CHECK (last_observed >= 0)
);
CREATE TABLE ga4_mcp_oauth.refresh_grant (
    id text PRIMARY KEY CHECK (length(id) = 36),
    binding bytea NOT NULL CHECK (octet_length(binding) = 32),
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0),
    expires_at bigint NOT NULL,
    sealed bytea CHECK (octet_length(sealed) BETWEEN 29 AND 16412),
    lease_started bigint,
    CHECK ((sealed IS NULL) = (lease_started IS NOT NULL))
);

-- Serialize state transitions with the operator-owned policy row. A backward
-- database clock fails closed. Never accept a caller-selected lease clock.
CREATE FUNCTION ga4_mcp_oauth.sample_clock() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    previous bigint;
    observed bigint;
BEGIN
    SELECT last_observed INTO previous FROM ga4_mcp_oauth.policy WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'OAuth custody unavailable';
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()))::bigint;
    IF observed < previous THEN
        RAISE EXCEPTION 'OAuth custody clock unavailable';
    END IF;
    UPDATE ga4_mcp_oauth.policy SET last_observed = observed WHERE singleton;
    RETURN observed;
END;
$$;

-- A sample taken before the client measures its remaining monotonic lifetime
-- conservatively anchors the new absolute deadline to database time.
CREATE FUNCTION ga4_mcp_oauth.create_grant(
    p_id text, p_binding bytea, p_sealed bytea, p_sample bigint, p_ttl bigint
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    observed bigint;
    capacity integer;
BEGIN
    observed := ga4_mcp_oauth.sample_clock();
    IF p_id IS NULL OR length(p_id) <> 36
        OR p_binding IS NULL OR octet_length(p_binding) <> 32
        OR p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 16412
        OR p_sample IS NULL OR p_sample NOT BETWEEN observed - 10 AND observed
        OR p_ttl IS NULL OR p_ttl NOT BETWEEN 1 AND 3600
        OR p_sample + p_ttl <= observed THEN
        RETURN false;
    END IF;
    DELETE FROM ga4_mcp_oauth.refresh_grant WHERE expires_at <= observed;
    SELECT max_grants INTO capacity FROM ga4_mcp_oauth.policy WHERE singleton;
    IF (SELECT count(*) FROM ga4_mcp_oauth.refresh_grant) >= capacity THEN
        RETURN false;
    END IF;
    INSERT INTO ga4_mcp_oauth.refresh_grant (id, binding, expires_at, sealed)
        VALUES (p_id, p_binding, p_sample + p_ttl, p_sealed)
        ON CONFLICT (id) DO NOTHING;
    RETURN FOUND;
END;
$$;

-- Consume the previous ciphertext before the provider request. An uncertain
-- exchange, replica crash or lost response cannot retry that credential.
-- Never automatically clear an abandoned lease; require fresh authorization.
CREATE FUNCTION ga4_mcp_oauth.claim_refresh(p_id text, p_binding bytea)
RETURNS TABLE (lease_generation bigint, old_sealed bytea, remaining bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    observed bigint;
    selected ga4_mcp_oauth.refresh_grant%ROWTYPE;
BEGIN
    observed := ga4_mcp_oauth.sample_clock();
    SELECT * INTO selected FROM ga4_mcp_oauth.refresh_grant
        WHERE id = p_id AND binding = p_binding AND expires_at > observed
            AND sealed IS NOT NULL AND generation < 9223372036854775807
        FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    UPDATE ga4_mcp_oauth.refresh_grant
        SET generation = selected.generation + 1, sealed = NULL, lease_started = observed
        WHERE id = p_id;
    RETURN QUERY SELECT selected.generation + 1, selected.sealed, selected.expires_at - observed;
END;
$$;

-- Publish exactly one successor, only while the original grant is live.
-- The provider's refresh lifetime can narrow but never extend local custody.
CREATE FUNCTION ga4_mcp_oauth.finish_refresh(
    p_id text, p_binding bytea, p_generation bigint, p_sealed bytea, p_rotation_ttl bigint
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    observed bigint;
    remaining bigint;
BEGIN
    observed := ga4_mcp_oauth.sample_clock();
    IF p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 16412
        OR (p_rotation_ttl IS NOT NULL AND p_rotation_ttl NOT BETWEEN 1 AND 3600) THEN
        RETURN 0;
    END IF;
    UPDATE ga4_mcp_oauth.refresh_grant
        SET expires_at = least(expires_at, lease_started + coalesce(p_rotation_ttl, 3600)),
            sealed = p_sealed, lease_started = NULL
        WHERE id = p_id AND binding = p_binding AND generation = p_generation
            AND sealed IS NULL AND lease_started IS NOT NULL
            AND expires_at > observed
            AND lease_started + coalesce(p_rotation_ttl, 3600) > observed
        RETURNING expires_at - observed INTO remaining;
    RETURN coalesce(remaining, 0);
END;
$$;

CREATE FUNCTION ga4_mcp_oauth.revoke_grant(p_id text, p_binding bytea) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    PERFORM ga4_mcp_oauth.sample_clock();
    DELETE FROM ga4_mcp_oauth.refresh_grant WHERE id = p_id AND binding = p_binding;
    RETURN FOUND;
END;
$$;


-- One operator-provisioned native authorization snapshot. Missing state is an
-- outage, not permission to recreate authority. All operations lock the same
-- custody policy before the snapshot, including provider refresh/revoke.
CREATE TABLE ga4_mcp_oauth.native_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    last_observed_ms bigint NOT NULL DEFAULT 0 CHECK (last_observed_ms >= 0),
    sealed bytea CHECK (octet_length(sealed) BETWEEN 29 AND 67108892),
    CHECK ((revision = 0) = (sealed IS NULL))
);

CREATE FUNCTION ga4_mcp_oauth.sample_native_clock() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $native$
DECLARE
    previous bigint;
    observed bigint;
BEGIN
    PERFORM ga4_mcp_oauth.sample_clock();
    SELECT last_observed_ms INTO previous FROM ga4_mcp_oauth.native_state
        WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Native OAuth state unavailable';
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF observed < previous THEN
        RAISE EXCEPTION 'Native OAuth clock unavailable';
    END IF;
    UPDATE ga4_mcp_oauth.native_state SET last_observed_ms = observed WHERE singleton;
    RETURN observed;
END;
$native$;

CREATE FUNCTION ga4_mcp_oauth.load_native_state()
RETURNS TABLE (state_revision bigint, observed_ms bigint, state_sealed bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $native$
DECLARE
    observed bigint;
BEGIN
    observed := ga4_mcp_oauth.sample_native_clock();
    RETURN QUERY SELECT revision, observed, sealed
        FROM ga4_mcp_oauth.native_state WHERE singleton;
END;
$native$;

-- CAS and provider-row retirement are one transaction. If the snapshot
-- revision changed, no retired reference is touched. Never return false for
-- a malformed request or ambiguous write.
CREATE FUNCTION ga4_mcp_oauth.commit_native_state(
    p_revision bigint, p_sealed bytea, p_ids text[], p_bindings bytea[]
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $native$
DECLARE
    current_revision bigint;
BEGIN
    PERFORM ga4_mcp_oauth.sample_native_clock();
    IF p_revision IS NULL OR p_revision < 0 OR p_revision >= 9223372036854775807
        OR p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 67108892
        OR p_ids IS NULL OR p_bindings IS NULL
        OR cardinality(p_ids) <> cardinality(p_bindings)
        OR cardinality(p_ids) > 8192
        OR EXISTS (
            SELECT 1 FROM unnest(p_ids, p_bindings) AS r(id, binding)
            WHERE r.id IS NULL OR length(r.id) <> 36
                OR r.binding IS NULL OR octet_length(r.binding) <> 32
        )
    THEN
        RAISE EXCEPTION 'Invalid native OAuth state update';
    END IF;
    SELECT revision INTO current_revision FROM ga4_mcp_oauth.native_state WHERE singleton;
    IF current_revision <> p_revision THEN
        RETURN false;
    END IF;
    UPDATE ga4_mcp_oauth.native_state
        SET revision = revision + 1, sealed = p_sealed WHERE singleton;
    DELETE FROM ga4_mcp_oauth.refresh_grant AS g
        USING unnest(p_ids, p_bindings) AS r(id, binding)
        WHERE g.id = r.id AND g.binding = r.binding;
    RETURN true;
END;
$native$;

REVOKE ALL ON ALL TABLES IN SCHEMA ga4_mcp_oauth FROM PUBLIC, ga4_mcp_oauth_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ga4_mcp_oauth FROM PUBLIC;
GRANT USAGE ON SCHEMA ga4_mcp_oauth TO ga4_mcp_oauth_runtime;
GRANT EXECUTE ON FUNCTION ga4_mcp_oauth.sample_clock(),
    ga4_mcp_oauth.create_grant(text, bytea, bytea, bigint, bigint),
    ga4_mcp_oauth.claim_refresh(text, bytea),
    ga4_mcp_oauth.finish_refresh(text, bytea, bigint, bytea, bigint),
    ga4_mcp_oauth.revoke_grant(text, bytea),
    ga4_mcp_oauth.load_native_state(),
    ga4_mcp_oauth.commit_native_state(bigint, bytea, text[], bytea[]) TO ga4_mcp_oauth_runtime;
COMMIT;
-- Owner must insert singleton policy and native_state rows. Missing rows deny custody.
