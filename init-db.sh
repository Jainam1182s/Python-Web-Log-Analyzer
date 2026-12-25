#!/bin/sh
set -e
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\getenv analyst_password ANALYST_PASSWORD
CREATE ROLE analyst LOGIN PASSWORD :'analyst_password';
GRANT CONNECT, CREATE ON DATABASE soc TO analyst;
CREATE SCHEMA analyst AUTHORIZATION analyst;
SQL
