-- 02_collect_granted.sql
-- Snapshots what each login account is GRANTED, read from the PostgreSQL catalogs
-- (pg_class ACLs, pg_roles, pg_auth_members), which any role can read:
--   attributes, direct role memberships, effective roles (nested roles, honouring INHERIT) and
--   table privileges, direct and inherited, on the schema named in config/settings.csv.
-- Each run is stored under a snapshot label, so the same script measures 'before' and 'after'
-- remediation. Re-running a label replaces that label's rows.
-- Limits: only the four privileges SELECT, INSERT, UPDATE and DELETE on tables, views and
-- partitioned tables. PUBLIC grants, column-level privileges, row-level security and predefined
-- roles such as pg_read_all_data are not resolved yet. A membership that can only be used through
-- SET ROLE (INHERIT false) does not count as holding the role's privileges.
-- Run: psql -U postgres -d privilege_audit -v snapshot=before -f sql/02_collect_granted.sql

\set ON_ERROR_STOP on
\if :{?snapshot}
\else
  \set snapshot before
\endif

-- The schema to analyse comes from config/settings.csv (loaded by sql/00_load_config.sql)
SELECT value AS target_schema FROM audit.setting WHERE key = 'target_schema'
\gset

BEGIN;

CREATE SCHEMA IF NOT EXISTS audit;

CREATE TABLE IF NOT EXISTS audit.accounts (
  snapshot        text        NOT NULL,
  account         text        NOT NULL,
  can_login       boolean     NOT NULL,
  is_superuser    boolean     NOT NULL,
  can_createrole  boolean     NOT NULL,
  member_of       text[]      NOT NULL,   -- direct memberships (what REVOKE role FROM account removes)
  collected_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (snapshot, account)
);
ALTER TABLE audit.accounts
  ADD COLUMN IF NOT EXISTS effective_roles text[] NOT NULL DEFAULT '{}';  -- roles whose privileges are inherited, nested ones included

CREATE TABLE IF NOT EXISTS audit.granted_privileges (
  snapshot     text NOT NULL,
  account      text NOT NULL,
  table_name   text NOT NULL,
  privilege    text NOT NULL,
  granted_via  text NOT NULL,        -- 'direct' or 'role:<role name>'
  PRIMARY KEY (snapshot, account, table_name, privilege, granted_via)
);

-- Replace any earlier rows for this snapshot label
DELETE FROM audit.granted_privileges WHERE snapshot = :'snapshot';
DELETE FROM audit.accounts           WHERE snapshot = :'snapshot';

-- Which roles each role inherits from, following nested memberships. PostgreSQL 16 and later store
-- the INHERIT option per membership; older versions use the member role's rolinherit attribute.
CREATE TEMP TABLE _reach ON COMMIT DROP AS
WITH RECURSIVE link AS (
  SELECT m.member, m.roleid,
         COALESCE((to_jsonb(m) ->> 'inherit_option')::boolean, mr.rolinherit) AS inherits
  FROM pg_auth_members m
  JOIN pg_roles mr ON mr.oid = m.member
), reach (account_oid, role_oid) AS (
  SELECT member, roleid FROM link WHERE inherits
  UNION
  SELECT r.account_oid, l.roleid
  FROM reach r
  JOIN link l ON l.member = r.role_oid
  WHERE l.inherits
)
SELECT account_oid, role_oid FROM reach;

-- Table privileges from the ACLs. A table with no ACL has the owner's default privileges.
CREATE TEMP TABLE _acl ON COMMIT DROP AS
SELECT c.relname::text AS table_name,
       x.grantee,
       x.privilege_type::text AS privilege
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
CROSS JOIN LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) AS x
WHERE n.nspname = :'target_schema'
  AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
  AND x.privilege_type IN ('SELECT', 'INSERT', 'UPDATE', 'DELETE');

-- Login accounts and their attributes
INSERT INTO audit.accounts
  (snapshot, account, can_login, is_superuser, can_createrole, member_of, effective_roles)
SELECT :'snapshot'::text, r.rolname::text, r.rolcanlogin, r.rolsuper, r.rolcreaterole,
       COALESCE(
         (SELECT array_agg(DISTINCT g.rolname::text ORDER BY g.rolname::text)
          FROM pg_auth_members m
          JOIN pg_roles g ON g.oid = m.roleid
          WHERE m.member = r.oid),
         '{}'),
       COALESCE(
         (SELECT array_agg(DISTINCT g.rolname::text ORDER BY g.rolname::text)
          FROM _reach rc
          JOIN pg_roles g ON g.oid = rc.role_oid
          WHERE rc.account_oid = r.oid),
         '{}')
FROM pg_roles r
WHERE r.rolcanlogin AND r.rolname <> 'postgres' AND r.rolname !~ '^pg_';

-- Table privileges: direct grants, plus grants inherited through roles (nested roles included)
INSERT INTO audit.granted_privileges (snapshot, account, table_name, privilege, granted_via)
SELECT :'snapshot'::text, a.account, l.table_name, l.privilege, 'direct'::text
FROM audit.accounts a
JOIN pg_roles r ON r.rolname = a.account
JOIN _acl l ON l.grantee = r.oid
WHERE a.snapshot = :'snapshot'
UNION
SELECT :'snapshot'::text, a.account, l.table_name, l.privilege, 'role:' || g.rolname::text
FROM audit.accounts a
JOIN pg_roles r ON r.rolname = a.account
JOIN _reach rc ON rc.account_oid = r.oid
JOIN pg_roles g ON g.oid = rc.role_oid
JOIN _acl l ON l.grantee = g.oid
WHERE a.snapshot = :'snapshot';

COMMIT;

-- Verification
SELECT count(*)                                         AS grant_rows,
       count(DISTINCT (account, table_name, privilege)) AS distinct_effective_privileges,
       count(DISTINCT account)                          AS accounts_with_grants,
       count(*) FILTER (WHERE granted_via = 'direct')   AS direct_rows
FROM audit.granted_privileges
WHERE snapshot = :'snapshot';

SELECT account, is_superuser, can_createrole, member_of
FROM audit.accounts
WHERE snapshot = :'snapshot'
  AND (is_superuser OR can_createrole OR cardinality(member_of) > 1)
ORDER BY account;

SELECT account, member_of, effective_roles
FROM audit.accounts
WHERE snapshot = :'snapshot'
  AND effective_roles <> member_of
ORDER BY account;

SELECT account,
       count(DISTINCT (table_name, privilege))        AS effective_privileges,
       count(*) FILTER (WHERE granted_via = 'direct') AS direct_rows
FROM audit.granted_privileges
WHERE snapshot = :'snapshot'
GROUP BY account
ORDER BY effective_privileges DESC, account;
