#!/bin/sh
set -eu

psql -v ON_ERROR_STOP=1 \
  --username "$POSTGRES_USER" \
  --dbname "$POSTGRES_DB" \
  -v app_user="$APP_DB_USER" \
  -v app_pass="$APP_DB_PASSWORD" <<-'EOSQL'
SELECT set_config('app.init_user', :'app_user', false);
SELECT set_config('app.init_pass', :'app_pass', false);

DO $$
DECLARE
    v_user TEXT := current_setting('app.init_user');
    v_pass TEXT := current_setting('app.init_pass');
BEGIN
    IF v_user = '' OR v_pass = '' THEN
        RAISE EXCEPTION 'APP_DB_USER and APP_DB_PASSWORD must not be empty';
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_user) THEN
        EXECUTE format(
            'CREATE ROLE %I LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT',
            v_user,
            v_pass
        );
    END IF;

    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE 'REVOKE CREATE ON SCHEMA public FROM PUBLIC';

    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', current_database(), v_user);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', v_user);

    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO %I', v_user);
    EXECUTE format('GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO %I', v_user);

    EXECUTE format('REVOKE UPDATE, DELETE, TRUNCATE ON TABLE payments, audit_logs FROM %I', v_user);
    EXECUTE format(
        'REVOKE DELETE, TRUNCATE ON TABLE users, rooms, contracts, meter_readings, invoices, maintenance_requests, payment_accounts FROM %I',
        v_user
    );

    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE ON TABLES TO %I',
        v_user
    );
    EXECUTE format(
        'ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO %I',
        v_user
    );
END
$$;
EOSQL
