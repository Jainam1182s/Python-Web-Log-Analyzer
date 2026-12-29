-- Run once as a migration administrator in a dedicated empty database.
BEGIN;
CREATE ROLE soc_portal NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA portal;
REVOKE ALL ON SCHEMA portal FROM PUBLIC;
GRANT USAGE ON SCHEMA portal TO soc_portal;

CREATE TABLE portal.links (
  tenant uuid NOT NULL, id uuid NOT NULL, digest bytea NOT NULL,
  expires timestamptz NOT NULL, retention integer NOT NULL CHECK(retention BETWEEN 1 AND 30),
  PRIMARY KEY (tenant,id)
);
CREATE TABLE portal.snapshots (
  tenant uuid NOT NULL, link uuid NOT NULL, received timestamptz DEFAULT now() NOT NULL,
  expires timestamptz NOT NULL, payload bytea NOT NULL,
  PRIMARY KEY (tenant,link,received),
  FOREIGN KEY (tenant,link) REFERENCES portal.links ON DELETE CASCADE
);
CREATE TABLE portal.audit (
  tenant uuid NOT NULL, recorded timestamptz DEFAULT now() NOT NULL,
  actor text NOT NULL, action text NOT NULL, link uuid,
  expires timestamptz DEFAULT now()+interval '30 days' NOT NULL
);
CREATE INDEX audit_lookup ON portal.audit(tenant,recorded DESC);
DO $$
DECLARE tbl text;
BEGIN
  FOREACH tbl IN ARRAY ARRAY['links','snapshots','audit'] LOOP
    EXECUTE format('ALTER TABLE portal.%I ENABLE ROW LEVEL SECURITY',tbl);
    EXECUTE format('ALTER TABLE portal.%I FORCE ROW LEVEL SECURITY',tbl);
    EXECUTE format('CREATE POLICY scope ON portal.%I TO soc_portal
        USING (tenant = nullif(current_setting(''portal.tenant'',true),'''')::uuid)
        WITH CHECK (tenant = nullif(current_setting(''portal.tenant'',true),'''')::uuid)',tbl);
    EXECUTE format('CREATE INDEX ON portal.%I(expires)',tbl);
  END LOOP;
END $$;
GRANT SELECT,INSERT,DELETE ON portal.links,portal.snapshots TO soc_portal;
GRANT UPDATE(digest,expires) ON portal.links TO soc_portal;
GRANT SELECT,INSERT ON portal.audit TO soc_portal;

-- Fixed maintenance statements only. No customer input or data returned.
CREATE ROLE soc_expiry NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA portal TO soc_expiry;
GRANT SELECT(expires),DELETE ON portal.links,portal.snapshots,portal.audit TO soc_expiry;
CREATE POLICY cleanup ON portal.snapshots TO soc_expiry USING (expires<=now());
CREATE POLICY cleanup ON portal.links TO soc_expiry USING (expires<=now());
CREATE POLICY cleanup ON portal.audit TO soc_expiry USING (expires<=now());
CREATE FUNCTION portal.expire() RETURNS void LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog AS $$
  DELETE FROM portal.snapshots WHERE expires<=now();
  DELETE FROM portal.links WHERE expires<=now();
  DELETE FROM portal.audit WHERE expires<=now();
$$;
GRANT CREATE ON SCHEMA portal TO soc_expiry;
ALTER FUNCTION portal.expire() OWNER TO soc_expiry;
REVOKE CREATE ON SCHEMA portal FROM soc_expiry;
REVOKE ALL ON FUNCTION portal.expire() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION portal.expire() TO soc_portal;
COMMIT;
