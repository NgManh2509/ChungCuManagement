CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION current_app_user_id()
RETURNS UUID AS $$
DECLARE
    v_val TEXT := NULLIF(current_setting('app.current_user_id', true), '');
BEGIN
    RETURN v_val::UUID;
EXCEPTION WHEN invalid_text_representation THEN
    RETURN NULL;
END;
$$ LANGUAGE plpgsql STABLE SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION current_app_user_role()
RETURNS TEXT AS $$
    SELECT NULLIF(current_setting('app.current_user_role', true), '');
$$ LANGUAGE sql STABLE SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION is_valid_storage_key(p_key TEXT)
RETURNS BOOLEAN AS $$
    SELECT p_key IS NOT NULL
        AND char_length(p_key) <= 255
        AND p_key ~ '^[a-zA-Z0-9][a-zA-Z0-9/_-]*\.(jpg|jpeg|png|webp)$'
        AND p_key NOT LIKE '%//%';
$$ LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION prevent_immutable_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Table % is append-only; % is not allowed', TG_TABLE_NAME, TG_OP
        USING ERRCODE = 'restrict_violation';
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION enforce_admin_actor()
RETURNS TRIGGER AS $$
DECLARE
    v_col_name TEXT := TG_ARGV[0];
    v_user_id UUID;
    v_is_admin BOOLEAN;
BEGIN
    v_user_id := (to_jsonb(NEW) ->> v_col_name)::UUID;
    IF v_user_id IS NULL THEN
        RETURN NEW;
    END IF;

    SELECT (role = 'ADMIN' AND is_active = true)
    INTO v_is_admin
    FROM public.users
    WHERE id = v_user_id;

    IF v_is_admin IS NOT TRUE THEN
        RAISE EXCEPTION 'Column % must reference an active ADMIN user (got %)', v_col_name, v_user_id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    phone VARCHAR(15) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    id_number_encrypted TEXT,
    id_number_hash CHAR(64) UNIQUE,
    id_number_last4 CHAR(4),
    role VARCHAR(20) NOT NULL DEFAULT 'TENANT',
    is_active BOOLEAN NOT NULL DEFAULT true,
    must_change_password BOOLEAN NOT NULL DEFAULT true,
    password_changed_at TIMESTAMPTZ,
    failed_login_attempts SMALLINT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    token_version INTEGER NOT NULL DEFAULT 1,
    last_login_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_users_phone_format CHECK (phone ~ '^\+?[0-9]{9,15}$'),
    CONSTRAINT check_users_full_name_nonempty CHECK (char_length(btrim(full_name)) >= 1),
    CONSTRAINT check_users_id_number_consistency CHECK (
        (id_number_encrypted IS NULL AND id_number_hash IS NULL AND id_number_last4 IS NULL)
        OR (id_number_encrypted IS NOT NULL AND id_number_hash IS NOT NULL AND id_number_last4 IS NOT NULL)
    ),
    CONSTRAINT check_users_id_number_hash_hex CHECK (
        id_number_hash IS NULL OR id_number_hash ~ '^[0-9a-f]{64}$'
    ),
    CONSTRAINT check_users_id_number_last4 CHECK (
        id_number_last4 IS NULL OR id_number_last4 ~ '^[0-9]{4}$'
    ),
    CONSTRAINT check_users_role CHECK (role IN ('ADMIN', 'TENANT')),
    CONSTRAINT check_users_failed_attempts CHECK (failed_login_attempts >= 0),
    CONSTRAINT check_users_token_version CHECK (token_version >= 1)
);

CREATE INDEX idx_users_role_active ON users (role, is_active);

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE user_sessions (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_token_hash CHAR(64) UNIQUE NOT NULL,
    ip_address INET,
    user_agent VARCHAR(255),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_user_sessions_token_hex CHECK (refresh_token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT check_user_sessions_expiry CHECK (expires_at > created_at)
);

CREATE INDEX idx_user_sessions_user_id ON user_sessions (user_id);
CREATE INDEX idx_user_sessions_active
    ON user_sessions (user_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE TABLE auth_tokens (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_type VARCHAR(30) NOT NULL,
    token_hash CHAR(64) UNIQUE NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_by UUID REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_auth_tokens_type CHECK (token_type IN ('ACCOUNT_ACTIVATION', 'PASSWORD_RESET')),
    CONSTRAINT check_auth_tokens_hash_hex CHECK (token_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT check_auth_tokens_expiry CHECK (expires_at > created_at)
);

CREATE INDEX idx_auth_tokens_user_active
    ON auth_tokens (user_id, token_type, expires_at)
    WHERE used_at IS NULL;

CREATE TRIGGER trg_auth_tokens_admin_actor
    BEFORE INSERT OR UPDATE OF created_by ON auth_tokens
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('created_by');

CREATE TABLE payment_accounts (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    bank_bin VARCHAR(10) NOT NULL,
    bank_name VARCHAR(100) NOT NULL,
    account_number VARCHAR(30) NOT NULL,
    account_holder VARCHAR(100) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    updated_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_payment_accounts_bin CHECK (bank_bin ~ '^[0-9]{6,10}$'),
    CONSTRAINT check_payment_accounts_number CHECK (account_number ~ '^[0-9A-Za-z]{4,30}$'),
    CONSTRAINT check_payment_accounts_holder_nonempty CHECK (char_length(btrim(account_holder)) >= 1)
);

CREATE UNIQUE INDEX unique_active_payment_account
    ON payment_accounts (is_active)
    WHERE is_active = true;

CREATE TRIGGER trg_payment_accounts_updated_at
    BEFORE UPDATE ON payment_accounts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_payment_accounts_admin_actor
    BEFORE INSERT OR UPDATE OF updated_by ON payment_accounts
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('updated_by');

CREATE TABLE rooms (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    room_name VARCHAR(50) UNIQUE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'AVAILABLE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_rooms_name_nonempty CHECK (char_length(btrim(room_name)) >= 1),
    CONSTRAINT check_rooms_status CHECK (status IN ('AVAILABLE', 'OCCUPIED', 'MAINTENANCE'))
);

CREATE TRIGGER trg_rooms_updated_at
    BEFORE UPDATE ON rooms
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE contracts (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    start_date DATE NOT NULL,
    end_date DATE,
    terminated_at TIMESTAMPTZ,
    base_rent BIGINT NOT NULL,
    electric_price BIGINT NOT NULL,
    water_price BIGINT NOT NULL,
    fixed_services_fee BIGINT NOT NULL DEFAULT 0,
    deposit_amount BIGINT NOT NULL DEFAULT 0,
    initial_electric_index NUMERIC(10, 2) NOT NULL DEFAULT 0,
    initial_water_index NUMERIC(10, 2) NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'ACTIVE',
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT unique_contracts_id_room UNIQUE (id, room_id),
    CONSTRAINT unique_contracts_id_room_tenant UNIQUE (id, room_id, tenant_id),
    CONSTRAINT check_contracts_dates CHECK (end_date IS NULL OR end_date >= start_date),
    CONSTRAINT check_contracts_amounts CHECK (
        base_rent >= 0
        AND electric_price >= 0
        AND water_price >= 0
        AND fixed_services_fee >= 0
        AND deposit_amount >= 0
    ),
    CONSTRAINT check_contracts_initial_indexes CHECK (
        initial_electric_index >= 0
        AND initial_water_index >= 0
    ),
    CONSTRAINT check_contracts_status CHECK (status IN ('ACTIVE', 'TERMINATED')),
    CONSTRAINT check_contracts_terminated_at CHECK (
        (status = 'ACTIVE' AND terminated_at IS NULL)
        OR (status = 'TERMINATED' AND terminated_at IS NOT NULL)
    )
);

CREATE UNIQUE INDEX unique_active_contract_per_room
    ON contracts (room_id)
    WHERE status = 'ACTIVE';

CREATE INDEX idx_contracts_room_id ON contracts (room_id);
CREATE INDEX idx_contracts_tenant_id ON contracts (tenant_id);
CREATE INDEX idx_contracts_status ON contracts (status);

CREATE OR REPLACE FUNCTION guard_rooms_status()
RETURNS TRIGGER AS $$
DECLARE
    v_has_active_contract BOOLEAN;
BEGIN
    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM public.contracts WHERE room_id = NEW.id AND status = 'ACTIVE'
    ) INTO v_has_active_contract;

    IF v_has_active_contract AND NEW.status <> 'OCCUPIED' THEN
        RAISE EXCEPTION 'Cannot change room % status to % while an ACTIVE contract exists', NEW.id, NEW.status
            USING ERRCODE = 'check_violation';
    END IF;

    IF NOT v_has_active_contract AND NEW.status = 'OCCUPIED' THEN
        RAISE EXCEPTION 'Cannot mark room % as OCCUPIED without an ACTIVE contract', NEW.id
            USING ERRCODE = 'check_violation';
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_rooms_guard_status
    BEFORE UPDATE OF status ON rooms
    FOR EACH ROW EXECUTE FUNCTION guard_rooms_status();

CREATE OR REPLACE FUNCTION guard_contracts_write()
RETURNS TRIGGER AS $$
DECLARE
    v_room_status VARCHAR(20);
    v_tenant_ok BOOLEAN;
BEGIN
    IF TG_OP = 'INSERT' THEN
        SELECT (role = 'TENANT' AND (NEW.status <> 'ACTIVE' OR is_active = true))
        INTO v_tenant_ok
        FROM public.users
        WHERE id = NEW.tenant_id;

        IF v_tenant_ok IS NOT TRUE THEN
            RAISE EXCEPTION 'Contract tenant_id % must reference an active TENANT user', NEW.tenant_id
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.status = 'ACTIVE' THEN
            SELECT status INTO v_room_status
            FROM public.rooms
            WHERE id = NEW.room_id
            FOR UPDATE;

            IF v_room_status IS DISTINCT FROM 'AVAILABLE' THEN
                RAISE EXCEPTION 'Cannot create ACTIVE contract for room % with status %', NEW.room_id, v_room_status
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;

    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.room_id <> OLD.room_id OR NEW.tenant_id <> OLD.tenant_id OR NEW.created_by <> OLD.created_by THEN
            RAISE EXCEPTION 'Cannot change room_id, tenant_id, or created_by of an existing contract'
                USING ERRCODE = 'check_violation';
        END IF;

        IF OLD.status = 'TERMINATED' AND NEW.status = 'ACTIVE' THEN
            RAISE EXCEPTION 'Cannot reopen a TERMINATED contract; create a new contract instead'
                USING ERRCODE = 'check_violation';
        END IF;

        IF OLD.status = 'TERMINATED' AND (
            NEW.start_date <> OLD.start_date
            OR NEW.end_date IS DISTINCT FROM OLD.end_date
            OR NEW.terminated_at IS DISTINCT FROM OLD.terminated_at
            OR NEW.base_rent <> OLD.base_rent
            OR NEW.electric_price <> OLD.electric_price
            OR NEW.water_price <> OLD.water_price
            OR NEW.fixed_services_fee <> OLD.fixed_services_fee
            OR NEW.deposit_amount <> OLD.deposit_amount
            OR NEW.initial_electric_index <> OLD.initial_electric_index
            OR NEW.initial_water_index <> OLD.initial_water_index
        ) THEN
            RAISE EXCEPTION 'Cannot modify financial terms or dates of a TERMINATED contract'
                USING ERRCODE = 'restrict_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION sync_room_status_on_contract()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' AND NEW.status = 'ACTIVE' THEN
        UPDATE public.rooms SET status = 'OCCUPIED' WHERE id = NEW.room_id;
    ELSIF TG_OP = 'UPDATE' AND OLD.status = 'ACTIVE' AND NEW.status = 'TERMINATED' THEN
        UPDATE public.rooms SET status = 'AVAILABLE' WHERE id = NEW.room_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_contracts_updated_at
    BEFORE UPDATE ON contracts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_contracts_admin_actor
    BEFORE INSERT OR UPDATE OF created_by ON contracts
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('created_by');

CREATE TRIGGER trg_contracts_guard_write
    BEFORE INSERT OR UPDATE ON contracts
    FOR EACH ROW EXECUTE FUNCTION guard_contracts_write();

CREATE TRIGGER trg_contracts_sync_room_status
    AFTER INSERT OR UPDATE OF status ON contracts
    FOR EACH ROW EXECUTE FUNCTION sync_room_status_on_contract();

CREATE TABLE meter_readings (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    contract_id UUID NOT NULL,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    recorded_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    billing_month VARCHAR(7) NOT NULL,
    reading_type VARCHAR(20) NOT NULL DEFAULT 'MONTHLY',
    electric_prev NUMERIC(10, 2) NOT NULL,
    electric_curr NUMERIC(10, 2) NOT NULL,
    water_prev NUMERIC(10, 2) NOT NULL,
    water_curr NUMERIC(10, 2) NOT NULL,
    is_billed BOOLEAN NOT NULL DEFAULT false,
    electric_photo_key VARCHAR(255),
    water_photo_key VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_meter_readings_contract_room
        FOREIGN KEY (contract_id, room_id) REFERENCES contracts(id, room_id) ON DELETE RESTRICT,
    CONSTRAINT unique_meter_readings_id_contract UNIQUE (id, contract_id),
    CONSTRAINT check_meter_billing_month CHECK (billing_month ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    CONSTRAINT check_meter_reading_type CHECK (reading_type IN ('MONTHLY', 'CHECKOUT')),
    CONSTRAINT check_electric_index CHECK (electric_prev >= 0 AND electric_curr >= electric_prev),
    CONSTRAINT check_water_index CHECK (water_prev >= 0 AND water_curr >= water_prev),
    CONSTRAINT check_meter_electric_photo_key CHECK (
        electric_photo_key IS NULL OR is_valid_storage_key(electric_photo_key)
    ),
    CONSTRAINT check_meter_water_photo_key CHECK (
        water_photo_key IS NULL OR is_valid_storage_key(water_photo_key)
    ),
    CONSTRAINT unique_contract_month_reading UNIQUE (contract_id, billing_month, reading_type)
);

CREATE INDEX idx_meter_readings_contract_id ON meter_readings (contract_id);
CREATE INDEX idx_meter_readings_room_id ON meter_readings (room_id);
CREATE INDEX idx_meter_readings_unbilled
    ON meter_readings (billing_month)
    WHERE is_billed = false;

CREATE OR REPLACE FUNCTION guard_meter_readings_write()
RETURNS TRIGGER AS $$
DECLARE
    v_contract_status VARCHAR(20);
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.is_billed = true THEN
            RAISE EXCEPTION 'New meter reading must start with is_billed = false'
                USING ERRCODE = 'check_violation';
        END IF;

        SELECT status INTO v_contract_status
        FROM public.contracts
        WHERE id = NEW.contract_id;

        IF v_contract_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'Cannot record meter reading for non-ACTIVE contract %', NEW.contract_id
                USING ERRCODE = 'check_violation';
        END IF;

    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.is_billed = true THEN
            RAISE EXCEPTION 'Meter reading % has already been billed and cannot be modified', OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NEW.is_billed = true AND current_setting('app.internal_billing_sync', true) IS DISTINCT FROM 'on' THEN
            RAISE EXCEPTION 'is_billed can only be marked true automatically when creating an invoice'
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.contract_id <> OLD.contract_id OR NEW.room_id <> OLD.room_id THEN
            RAISE EXCEPTION 'Cannot reassign meter reading to a different contract or room'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_meter_readings_updated_at
    BEFORE UPDATE ON meter_readings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_meter_readings_admin_actor
    BEFORE INSERT OR UPDATE OF recorded_by ON meter_readings
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('recorded_by');

CREATE TRIGGER trg_meter_readings_guard_write
    BEFORE INSERT OR UPDATE ON meter_readings
    FOR EACH ROW EXECUTE FUNCTION guard_meter_readings_write();

CREATE TABLE invoices (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    invoice_code VARCHAR(30) UNIQUE NOT NULL,
    contract_id UUID NOT NULL REFERENCES contracts(id) ON DELETE RESTRICT,
    meter_reading_id UUID UNIQUE,
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    billing_month VARCHAR(7) NOT NULL,
    invoice_type VARCHAR(20) NOT NULL DEFAULT 'MONTHLY',
    electric_unit_price BIGINT NOT NULL DEFAULT 0,
    water_unit_price BIGINT NOT NULL DEFAULT 0,
    room_fee BIGINT NOT NULL DEFAULT 0,
    electric_fee BIGINT NOT NULL DEFAULT 0,
    water_fee BIGINT NOT NULL DEFAULT 0,
    service_fee BIGINT NOT NULL DEFAULT 0,
    other_fee BIGINT NOT NULL DEFAULT 0,
    debt_from_prev BIGINT NOT NULL DEFAULT 0,
    deposit_deduction BIGINT NOT NULL DEFAULT 0,
    total_amount BIGINT NOT NULL,
    refund_amount BIGINT NOT NULL DEFAULT 0,
    refunded_amount BIGINT NOT NULL DEFAULT 0,
    refund_status VARCHAR(20) NOT NULL DEFAULT 'NONE',
    paid_amount BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'UNPAID',
    carried_over_to_invoice_id UUID REFERENCES invoices(id) ON DELETE RESTRICT,
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    paid_at TIMESTAMPTZ,
    refunded_at TIMESTAMPTZ,

    CONSTRAINT fk_invoices_meter_reading_contract
        FOREIGN KEY (meter_reading_id, contract_id)
        REFERENCES meter_readings(id, contract_id) ON DELETE RESTRICT,
    CONSTRAINT check_invoices_code_format CHECK (invoice_code ~ '^[A-Z0-9]{4,30}$'),
    CONSTRAINT check_invoices_billing_month CHECK (billing_month ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    CONSTRAINT check_invoices_type CHECK (invoice_type IN ('MONTHLY', 'CHECKOUT')),
    CONSTRAINT check_invoices_amounts CHECK (
        electric_unit_price >= 0
        AND water_unit_price >= 0
        AND room_fee >= 0
        AND electric_fee >= 0
        AND water_fee >= 0
        AND service_fee >= 0
        AND other_fee >= 0
        AND debt_from_prev >= 0
        AND deposit_deduction >= 0
        AND total_amount >= 0
        AND refund_amount >= 0
        AND refunded_amount >= 0
        AND paid_amount >= 0
    ),
    CONSTRAINT check_invoices_monthly_no_deposit_or_refund CHECK (
        invoice_type <> 'MONTHLY'
        OR (deposit_deduction = 0 AND refund_amount = 0 AND refunded_amount = 0 AND refund_status = 'NONE')
    ),
    CONSTRAINT check_invoices_total_formula CHECK (
        total_amount = room_fee + electric_fee + water_fee + service_fee + other_fee + debt_from_prev - deposit_deduction
    ),
    CONSTRAINT check_invoices_refund_exclusive CHECK (NOT (total_amount > 0 AND refund_amount > 0)),
    CONSTRAINT check_invoices_paid_lte_total CHECK (paid_amount <= total_amount),
    CONSTRAINT check_invoices_refunded_lte_refund CHECK (refunded_amount <= refund_amount),
    CONSTRAINT check_invoices_status CHECK (status IN ('UNPAID', 'PARTIAL', 'PAID', 'CARRIED_OVER')),
    CONSTRAINT check_invoices_status_consistency CHECK (
        (status = 'UNPAID' AND total_amount > 0 AND paid_amount = 0 AND paid_at IS NULL AND carried_over_to_invoice_id IS NULL)
        OR (status = 'PARTIAL' AND paid_amount > 0 AND paid_amount < total_amount AND paid_at IS NULL AND carried_over_to_invoice_id IS NULL)
        OR (status = 'PAID' AND paid_amount = total_amount AND paid_at IS NOT NULL AND carried_over_to_invoice_id IS NULL)
        OR (status = 'CARRIED_OVER' AND paid_amount < total_amount AND paid_at IS NULL AND carried_over_to_invoice_id IS NOT NULL AND carried_over_to_invoice_id <> id)
    ),
    CONSTRAINT check_invoices_refund_status CHECK (refund_status IN ('NONE', 'PENDING', 'REFUNDED')),
    CONSTRAINT check_invoices_refund_consistency CHECK (
        (refund_amount = 0 AND refunded_amount = 0 AND refund_status = 'NONE' AND refunded_at IS NULL)
        OR (refund_amount > 0 AND refunded_amount < refund_amount AND refund_status = 'PENDING' AND refunded_at IS NULL)
        OR (refund_amount > 0 AND refunded_amount = refund_amount AND refund_status = 'REFUNDED' AND refunded_at IS NOT NULL)
    ),
    CONSTRAINT unique_contract_month_invoice UNIQUE (contract_id, billing_month, invoice_type)
);

CREATE INDEX idx_invoices_contract_id ON invoices (contract_id);
CREATE INDEX idx_invoices_billing_month ON invoices (billing_month);
CREATE INDEX idx_invoices_status ON invoices (status);
CREATE INDEX idx_invoices_carried_over_to ON invoices (carried_over_to_invoice_id)
    WHERE carried_over_to_invoice_id IS NOT NULL;
CREATE INDEX idx_invoices_pending_refund ON invoices (refund_status)
    WHERE refund_status = 'PENDING';

CREATE OR REPLACE FUNCTION guard_invoices_write()
RETURNS TRIGGER AS $$
DECLARE
    v_deposit BIGINT;
    v_reading_type VARCHAR(20);
    v_reading_month VARCHAR(7);
    v_reading_billed BOOLEAN;
    v_target_contract_id UUID;
    v_internal_payment BOOLEAN := (current_setting('app.internal_payment_sync', true) = 'on');
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.paid_amount <> 0 OR NEW.refunded_amount <> 0 THEN
            RAISE EXCEPTION 'paid_amount and refunded_amount must start at 0; record receipts/refunds via payments table'
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.status = 'CARRIED_OVER' THEN
            RAISE EXCEPTION 'New invoice cannot be created with CARRIED_OVER status'
                USING ERRCODE = 'check_violation';
        END IF;

        IF NEW.invoice_type = 'CHECKOUT' THEN
            SELECT deposit_amount INTO v_deposit
            FROM public.contracts
            WHERE id = NEW.contract_id;

            IF NEW.deposit_deduction + NEW.refund_amount > v_deposit THEN
                RAISE EXCEPTION 'deposit_deduction (%) + refund_amount (%) cannot exceed contract deposit_amount (%)',
                    NEW.deposit_deduction, NEW.refund_amount, v_deposit
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;

        IF NEW.meter_reading_id IS NOT NULL THEN
            SELECT reading_type, billing_month, is_billed
            INTO v_reading_type, v_reading_month, v_reading_billed
            FROM public.meter_readings
            WHERE id = NEW.meter_reading_id
            FOR UPDATE;

            IF v_reading_billed IS TRUE THEN
                RAISE EXCEPTION 'Meter reading % has already been billed', NEW.meter_reading_id
                    USING ERRCODE = 'check_violation';
            END IF;

            IF v_reading_type IS DISTINCT FROM NEW.invoice_type
                OR v_reading_month IS DISTINCT FROM NEW.billing_month THEN
                RAISE EXCEPTION 'Invoice type/month (%/%) does not match meter reading (%/%)',
                    NEW.invoice_type, NEW.billing_month, v_reading_type, v_reading_month
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;

    ELSIF TG_OP = 'UPDATE' THEN
        IF OLD.status = 'CARRIED_OVER' THEN
            RAISE EXCEPTION 'Invoice % is CARRIED_OVER and cannot be modified', OLD.id
                USING ERRCODE = 'restrict_violation';
        END IF;

        IF NOT v_internal_payment THEN
            IF NEW.paid_amount <> OLD.paid_amount
                OR NEW.refunded_amount <> OLD.refunded_amount
                OR NEW.refunded_at IS DISTINCT FROM OLD.refunded_at THEN
                RAISE EXCEPTION 'Payment and refund amounts must only be updated by inserting into payments table'
                    USING ERRCODE = 'restrict_violation';
            END IF;

            IF NEW.refund_status <> OLD.refund_status
                AND NOT (
                    OLD.status = 'UNPAID'
                    AND OLD.paid_amount = 0
                    AND OLD.refunded_amount = 0
                    AND NEW.refund_status IN ('NONE', 'PENDING')
                ) THEN
                RAISE EXCEPTION 'refund_status can only transition to REFUNDED via payments table'
                    USING ERRCODE = 'restrict_violation';
            END IF;

            IF NEW.status <> OLD.status
                AND NEW.status <> 'CARRIED_OVER'
                AND NOT (OLD.status = 'UNPAID' AND OLD.paid_amount = 0 AND NEW.total_amount = 0 AND NEW.status = 'PAID') THEN
                RAISE EXCEPTION 'Invoice status can only transition to PAID/PARTIAL via payments table'
                    USING ERRCODE = 'restrict_violation';
            END IF;
        END IF;

        IF NEW.status = 'CARRIED_OVER' AND OLD.status <> 'CARRIED_OVER' THEN
            IF OLD.status NOT IN ('UNPAID', 'PARTIAL') THEN
                RAISE EXCEPTION 'Only UNPAID or PARTIAL invoices can be carried over'
                    USING ERRCODE = 'check_violation';
            END IF;

            SELECT contract_id INTO v_target_contract_id
            FROM public.invoices
            WHERE id = NEW.carried_over_to_invoice_id;

            IF v_target_contract_id IS DISTINCT FROM OLD.contract_id THEN
                RAISE EXCEPTION 'carried_over_to_invoice_id must belong to the same contract'
                    USING ERRCODE = 'check_violation';
            END IF;
        END IF;

        IF (
            NEW.invoice_code <> OLD.invoice_code
            OR NEW.contract_id <> OLD.contract_id
            OR NEW.meter_reading_id IS DISTINCT FROM OLD.meter_reading_id
            OR NEW.billing_month <> OLD.billing_month
            OR NEW.invoice_type <> OLD.invoice_type
            OR NEW.electric_unit_price <> OLD.electric_unit_price
            OR NEW.water_unit_price <> OLD.water_unit_price
            OR NEW.room_fee <> OLD.room_fee
            OR NEW.electric_fee <> OLD.electric_fee
            OR NEW.water_fee <> OLD.water_fee
            OR NEW.service_fee <> OLD.service_fee
            OR NEW.other_fee <> OLD.other_fee
            OR NEW.debt_from_prev <> OLD.debt_from_prev
            OR NEW.deposit_deduction <> OLD.deposit_deduction
            OR NEW.total_amount <> OLD.total_amount
            OR NEW.refund_amount <> OLD.refund_amount
        ) THEN
            IF OLD.status <> 'UNPAID' OR OLD.paid_amount > 0 OR OLD.refunded_amount > 0 THEN
                RAISE EXCEPTION 'Cannot alter financial snapshot of invoice % after payment/refund/carry-over', OLD.id
                    USING ERRCODE = 'restrict_violation';
            END IF;

            IF NEW.invoice_type = 'CHECKOUT' THEN
                SELECT deposit_amount INTO v_deposit
                FROM public.contracts
                WHERE id = NEW.contract_id;

                IF NEW.deposit_deduction + NEW.refund_amount > v_deposit THEN
                    RAISE EXCEPTION 'deposit_deduction (%) + refund_amount (%) cannot exceed contract deposit_amount (%)',
                        NEW.deposit_deduction, NEW.refund_amount, v_deposit
                        USING ERRCODE = 'check_violation';
                END IF;
            END IF;
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE OR REPLACE FUNCTION mark_meter_reading_billed()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.meter_reading_id IS NOT NULL THEN
        PERFORM set_config('app.internal_billing_sync', 'on', true);
        UPDATE public.meter_readings
        SET is_billed = true
        WHERE id = NEW.meter_reading_id;
        PERFORM set_config('app.internal_billing_sync', 'off', true);
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_invoices_updated_at
    BEFORE UPDATE ON invoices
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_invoices_admin_actor
    BEFORE INSERT OR UPDATE OF created_by ON invoices
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('created_by');

CREATE TRIGGER trg_invoices_guard_write
    BEFORE INSERT OR UPDATE ON invoices
    FOR EACH ROW EXECUTE FUNCTION guard_invoices_write();

CREATE TRIGGER trg_invoices_mark_meter_billed
    AFTER INSERT ON invoices
    FOR EACH ROW EXECUTE FUNCTION mark_meter_reading_billed();

CREATE TABLE payments (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    invoice_id UUID NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
    transaction_type VARCHAR(20) NOT NULL DEFAULT 'PAYMENT',
    amount BIGINT NOT NULL,
    payment_method VARCHAR(20) NOT NULL DEFAULT 'BANK_TRANSFER',
    transaction_ref VARCHAR(100),
    note TEXT,
    recorded_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_payments_type CHECK (transaction_type IN ('PAYMENT', 'REFUND')),
    CONSTRAINT check_payments_amount CHECK (amount > 0),
    CONSTRAINT check_payments_method CHECK (payment_method IN ('BANK_TRANSFER', 'CASH')),
    CONSTRAINT check_payments_transaction_ref_nonempty CHECK (
        transaction_ref IS NULL OR char_length(btrim(transaction_ref)) >= 1
    )
);

CREATE UNIQUE INDEX unique_payments_transaction_ref
    ON payments (transaction_ref)
    WHERE transaction_ref IS NOT NULL;

CREATE INDEX idx_payments_invoice_id ON payments (invoice_id);
CREATE INDEX idx_payments_recorded_by ON payments (recorded_by);
CREATE INDEX idx_payments_paid_at ON payments (paid_at DESC);

CREATE OR REPLACE FUNCTION sync_invoice_on_payment()
RETURNS TRIGGER AS $$
DECLARE
    v_inv public.invoices%ROWTYPE;
    v_new_paid BIGINT;
    v_new_refunded BIGINT;
BEGIN
    SELECT * INTO v_inv
    FROM public.invoices
    WHERE id = NEW.invoice_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'Invoice % not found', NEW.invoice_id;
    END IF;

    PERFORM set_config('app.internal_payment_sync', 'on', true);

    IF NEW.transaction_type = 'PAYMENT' THEN
        IF v_inv.status NOT IN ('UNPAID', 'PARTIAL') THEN
            RAISE EXCEPTION 'Cannot record PAYMENT on invoice % with status %', v_inv.id, v_inv.status
                USING ERRCODE = 'check_violation';
        END IF;

        v_new_paid := v_inv.paid_amount + NEW.amount;
        IF v_new_paid > v_inv.total_amount THEN
            RAISE EXCEPTION 'Payment exceeds remaining invoice balance (% + % > %)',
                v_inv.paid_amount, NEW.amount, v_inv.total_amount
                USING ERRCODE = 'check_violation';
        END IF;

        UPDATE public.invoices
        SET paid_amount = v_new_paid,
            status = CASE WHEN v_new_paid = total_amount THEN 'PAID' ELSE 'PARTIAL' END,
            paid_at = CASE WHEN v_new_paid = total_amount THEN NEW.paid_at ELSE NULL END
        WHERE id = v_inv.id;

    ELSIF NEW.transaction_type = 'REFUND' THEN
        IF v_inv.invoice_type <> 'CHECKOUT' OR v_inv.refund_amount = 0 THEN
            RAISE EXCEPTION 'Invoice % has no deposit refund to disburse', v_inv.id
                USING ERRCODE = 'check_violation';
        END IF;

        IF v_inv.refund_status <> 'PENDING' THEN
            RAISE EXCEPTION 'Cannot record REFUND on invoice % with refund_status %', v_inv.id, v_inv.refund_status
                USING ERRCODE = 'check_violation';
        END IF;

        v_new_refunded := v_inv.refunded_amount + NEW.amount;
        IF v_new_refunded > v_inv.refund_amount THEN
            RAISE EXCEPTION 'Refund exceeds remaining refund balance (% + % > %)',
                v_inv.refunded_amount, NEW.amount, v_inv.refund_amount
                USING ERRCODE = 'check_violation';
        END IF;

        UPDATE public.invoices
        SET refunded_amount = v_new_refunded,
            refund_status = CASE WHEN v_new_refunded = refund_amount THEN 'REFUNDED' ELSE 'PENDING' END,
            refunded_at = CASE WHEN v_new_refunded = refund_amount THEN NEW.paid_at ELSE NULL END
        WHERE id = v_inv.id;
    END IF;

    PERFORM set_config('app.internal_payment_sync', 'off', true);
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_payments_admin_actor
    BEFORE INSERT ON payments
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('recorded_by');

CREATE TRIGGER trg_payments_immutable
    BEFORE UPDATE OR DELETE ON payments
    FOR EACH ROW EXECUTE FUNCTION prevent_immutable_mutation();

CREATE TRIGGER trg_payments_sync_invoice
    AFTER INSERT ON payments
    FOR EACH ROW EXECUTE FUNCTION sync_invoice_on_payment();

CREATE TABLE maintenance_requests (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    contract_id UUID NOT NULL,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    description TEXT NOT NULL,
    image_keys TEXT[] NOT NULL DEFAULT '{}',
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    resolution_note TEXT,
    resolved_by UUID REFERENCES users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,

    CONSTRAINT fk_maintenance_contract_room_tenant
        FOREIGN KEY (contract_id, room_id, tenant_id)
        REFERENCES contracts(id, room_id, tenant_id) ON DELETE RESTRICT,
    CONSTRAINT check_maintenance_description_len CHECK (char_length(btrim(description)) BETWEEN 1 AND 2000),
    CONSTRAINT check_maintenance_image_keys_limit CHECK (cardinality(image_keys) <= 5),
    CONSTRAINT check_maintenance_resolution_note_len CHECK (
        resolution_note IS NULL OR char_length(resolution_note) <= 2000
    ),
    CONSTRAINT check_maintenance_status CHECK (status IN ('PENDING', 'IN_PROGRESS', 'RESOLVED')),
    CONSTRAINT check_maintenance_resolved_consistency CHECK (
        (status = 'RESOLVED' AND resolved_at IS NOT NULL AND resolved_by IS NOT NULL)
        OR (status <> 'RESOLVED' AND resolved_at IS NULL AND resolved_by IS NULL)
    )
);

CREATE INDEX idx_maintenance_requests_contract_id ON maintenance_requests (contract_id);
CREATE INDEX idx_maintenance_requests_room_id ON maintenance_requests (room_id);
CREATE INDEX idx_maintenance_requests_tenant_id ON maintenance_requests (tenant_id);
CREATE INDEX idx_maintenance_requests_status ON maintenance_requests (status);

CREATE OR REPLACE FUNCTION guard_maintenance_request_write()
RETURNS TRIGGER AS $$
DECLARE
    v_contract_status VARCHAR(20);
    v_key TEXT;
BEGIN
    FOREACH v_key IN ARRAY NEW.image_keys LOOP
        IF NOT public.is_valid_storage_key(v_key) THEN
            RAISE EXCEPTION 'Invalid maintenance image storage key: %', v_key
                USING ERRCODE = 'check_violation';
        END IF;
    END LOOP;

    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'PENDING' THEN
            RAISE EXCEPTION 'New maintenance request must start with PENDING status'
                USING ERRCODE = 'check_violation';
        END IF;

        SELECT status INTO v_contract_status
        FROM public.contracts
        WHERE id = NEW.contract_id;

        IF v_contract_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'Cannot file maintenance request for non-ACTIVE contract %', NEW.contract_id
                USING ERRCODE = 'check_violation';
        END IF;

    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.contract_id <> OLD.contract_id
            OR NEW.room_id <> OLD.room_id
            OR NEW.tenant_id <> OLD.tenant_id THEN
            RAISE EXCEPTION 'Cannot reassign maintenance request to another contract, room, or tenant'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public;

CREATE TRIGGER trg_maintenance_requests_updated_at
    BEFORE UPDATE ON maintenance_requests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TRIGGER trg_maintenance_requests_admin_actor
    BEFORE INSERT OR UPDATE OF resolved_by ON maintenance_requests
    FOR EACH ROW EXECUTE FUNCTION enforce_admin_actor('resolved_by');

CREATE TRIGGER trg_maintenance_requests_guard_write
    BEFORE INSERT OR UPDATE ON maintenance_requests
    FOR EACH ROW EXECUTE FUNCTION guard_maintenance_request_write();

CREATE TABLE notifications (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type VARCHAR(30) NOT NULL,
    title VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    reference_id UUID,
    is_read BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_notifications_title_nonempty CHECK (char_length(btrim(title)) >= 1),
    CONSTRAINT check_notifications_message_len CHECK (char_length(btrim(message)) BETWEEN 1 AND 1000),
    CONSTRAINT check_notifications_type CHECK (
        type IN (
            'INVOICE_CREATED',
            'PAYMENT_RECORDED',
            'REFUND_RECORDED',
            'MAINTENANCE_CREATED',
            'MAINTENANCE_RESOLVED',
            'CONTRACT_CREATED',
            'CONTRACT_TERMINATED',
            'SYSTEM'
        )
    )
);

CREATE INDEX idx_notifications_user_id ON notifications (user_id, created_at DESC);
CREATE INDEX idx_notifications_user_unread
    ON notifications (user_id, created_at DESC)
    WHERE is_read = false;

CREATE OR REPLACE FUNCTION guard_notifications_update()
RETURNS TRIGGER AS $$
BEGIN
    IF NEW.user_id <> OLD.user_id
        OR NEW.type <> OLD.type
        OR NEW.title <> OLD.title
        OR NEW.message <> OLD.message
        OR NEW.reference_id IS DISTINCT FROM OLD.reference_id
        OR NEW.created_at <> OLD.created_at THEN
        RAISE EXCEPTION 'Only is_read can be updated on notifications'
            USING ERRCODE = 'restrict_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql SET search_path = pg_catalog, public;

CREATE TRIGGER trg_notifications_guard_update
    BEFORE UPDATE ON notifications
    FOR EACH ROW EXECUTE FUNCTION guard_notifications_update();

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    actor_id UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_role VARCHAR(20),
    action VARCHAR(60) NOT NULL,
    entity_type VARCHAR(40) NOT NULL,
    entity_id UUID,
    old_values JSONB,
    new_values JSONB,
    ip_address INET,
    user_agent VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_audit_logs_actor_role CHECK (
        actor_role IS NULL OR actor_role IN ('ADMIN', 'TENANT', 'SYSTEM')
    ),
    CONSTRAINT check_audit_logs_action_nonempty CHECK (char_length(btrim(action)) >= 1),
    CONSTRAINT check_audit_logs_entity_nonempty CHECK (char_length(btrim(entity_type)) >= 1)
);

CREATE INDEX idx_audit_logs_actor_id ON audit_logs (actor_id, created_at DESC);
CREATE INDEX idx_audit_logs_entity ON audit_logs (entity_type, entity_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs (action, created_at DESC);

CREATE TRIGGER trg_audit_logs_immutable
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION prevent_immutable_mutation();

ALTER TABLE contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE meter_readings ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE payments ENABLE ROW LEVEL SECURITY;
ALTER TABLE maintenance_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE notifications ENABLE ROW LEVEL SECURITY;

CREATE POLICY contracts_admin_all ON contracts
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY contracts_tenant_select ON contracts
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND tenant_id = current_app_user_id()
    );

CREATE POLICY meter_readings_admin_all ON meter_readings
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY meter_readings_tenant_select ON meter_readings
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND EXISTS (
            SELECT 1 FROM contracts c
            WHERE c.id = meter_readings.contract_id
              AND c.tenant_id = current_app_user_id()
        )
    );

CREATE POLICY invoices_admin_all ON invoices
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY invoices_tenant_select ON invoices
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND EXISTS (
            SELECT 1 FROM contracts c
            WHERE c.id = invoices.contract_id
              AND c.tenant_id = current_app_user_id()
        )
    );

CREATE POLICY payments_admin_all ON payments
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY payments_tenant_select ON payments
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND EXISTS (
            SELECT 1
            FROM invoices i
            JOIN contracts c ON c.id = i.contract_id
            WHERE i.id = payments.invoice_id
              AND c.tenant_id = current_app_user_id()
        )
    );

CREATE POLICY maintenance_requests_admin_all ON maintenance_requests
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY maintenance_requests_tenant_select ON maintenance_requests
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND tenant_id = current_app_user_id()
    );

CREATE POLICY maintenance_requests_tenant_insert ON maintenance_requests
    FOR INSERT
    WITH CHECK (
        current_app_user_role() = 'TENANT'
        AND tenant_id = current_app_user_id()
    );

CREATE POLICY notifications_admin_all ON notifications
    FOR ALL
    USING (current_app_user_role() = 'ADMIN')
    WITH CHECK (current_app_user_role() = 'ADMIN');

CREATE POLICY notifications_tenant_select ON notifications
    FOR SELECT
    USING (
        current_app_user_role() = 'TENANT'
        AND user_id = current_app_user_id()
    );

CREATE POLICY notifications_tenant_update ON notifications
    FOR UPDATE
    USING (
        current_app_user_role() = 'TENANT'
        AND user_id = current_app_user_id()
    )
    WITH CHECK (
        current_app_user_role() = 'TENANT'
        AND user_id = current_app_user_id()
    );
