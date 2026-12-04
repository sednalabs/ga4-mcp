-- Apply after ga4-native-oauth-custody.sql as the schema owner.
-- Separate, encrypted, revision-fenced browser state. Browser CAS cannot
-- retire provider grants; runtime has no direct table access.
BEGIN;
CREATE TABLE ga4_mcp_oauth.browser_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
    last_observed_ms bigint NOT NULL DEFAULT 0 CHECK (last_observed_ms >= 0),
    sealed bytea CHECK (octet_length(sealed) BETWEEN 29 AND 67108892),
    CHECK ((revision = 0) = (sealed IS NULL))
);

CREATE FUNCTION ga4_mcp_oauth.sample_browser_clock() RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $browser$
DECLARE
    previous bigint;
    observed bigint;
BEGIN
    PERFORM ga4_mcp_oauth.sample_clock();
    SELECT last_observed_ms INTO previous FROM ga4_mcp_oauth.browser_state
        WHERE singleton FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'Native OAuth browser state unavailable';
    END IF;
    observed := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
    IF observed < previous THEN
        RAISE EXCEPTION 'Native OAuth browser clock unavailable';
    END IF;
    UPDATE ga4_mcp_oauth.browser_state SET last_observed_ms = observed WHERE singleton;
    RETURN observed;
END;
$browser$;

CREATE FUNCTION ga4_mcp_oauth.load_browser_state()
RETURNS TABLE (state_revision bigint, observed_ms bigint, state_sealed bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $browser$
DECLARE
    observed bigint;
BEGIN
    observed := ga4_mcp_oauth.sample_browser_clock();
    RETURN QUERY SELECT revision, observed, sealed
        FROM ga4_mcp_oauth.browser_state WHERE singleton;
END;
$browser$;

CREATE FUNCTION ga4_mcp_oauth.commit_browser_state(p_revision bigint, p_sealed bytea)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $browser$
DECLARE
    current_revision bigint;
BEGIN
    PERFORM ga4_mcp_oauth.sample_browser_clock();
    IF p_revision IS NULL OR p_revision < 0 OR p_revision >= 9223372036854775807
        OR p_sealed IS NULL OR octet_length(p_sealed) NOT BETWEEN 29 AND 67108892
    THEN
        RAISE EXCEPTION 'Invalid native OAuth browser update';
    END IF;
    SELECT revision INTO current_revision FROM ga4_mcp_oauth.browser_state WHERE singleton;
    IF current_revision <> p_revision THEN
        RETURN false;
    END IF;
    UPDATE ga4_mcp_oauth.browser_state
        SET revision = revision + 1, sealed = p_sealed WHERE singleton;
    RETURN true;
END;
$browser$;

REVOKE ALL ON ga4_mcp_oauth.browser_state FROM PUBLIC, ga4_mcp_oauth_runtime;
REVOKE ALL ON FUNCTION ga4_mcp_oauth.sample_browser_clock(),
    ga4_mcp_oauth.load_browser_state(),
    ga4_mcp_oauth.commit_browser_state(bigint, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ga4_mcp_oauth.load_browser_state(),
    ga4_mcp_oauth.commit_browser_state(bigint, bytea) TO ga4_mcp_oauth_runtime;
COMMIT;
-- Operator must insert a singleton browser_state row after provisioning.
-- A missing row is an outage; never auto-recreate or reset populated state.
