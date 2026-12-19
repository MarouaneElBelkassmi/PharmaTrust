-- Restricted application account for the AUDIT database (improvements 3.1 and 3.3).
--
-- 1. Start the application ONCE with the owner account so that it creates the tables and the
--    append-only triggers (app/audit/guard.py).
-- 2. Run this script as that owner:
--      psql "$OWNER_URL" -v app_role=pharmatrust_audit_app -v app_password='...' -f roles.sql
-- 3. Point PHARMATRUST_AUDIT_DB_URL at the new account. It can read and append, nothing else:
--    no UPDATE, DELETE or TRUNCATE on audit rows, no DDL (cannot drop or disable the triggers).
-- Use one such account per module database (identity, template, mes, pki, vault, state); those
-- need SELECT, INSERT, UPDATE, DELETE on their own tables only (see the end of this file).
-- Tested by tests/test_postgres.py::test_the_application_account_cannot_alter_the_audit_log.

CREATE ROLE :"app_role" LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO :"app_role";
GRANT SELECT, INSERT ON audit_events TO :"app_role";
REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM :"app_role";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"app_role";

-- Other module databases (run in each, as its owner, after the first start):
--   CREATE ROLE <module>_app LOGIN PASSWORD '...';
--   REVOKE CREATE ON SCHEMA public FROM PUBLIC;
--   GRANT USAGE ON SCHEMA public TO <module>_app;
--   GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO <module>_app;
--   GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO <module>_app;
