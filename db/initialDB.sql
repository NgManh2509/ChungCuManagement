DROP TABLE IF EXISTS notifications CASCADE;
DROP TABLE IF EXISTS payments CASCADE;
DROP TABLE IF EXISTS maintenance_requests CASCADE;
DROP TABLE IF EXISTS invoices CASCADE;
DROP TABLE IF EXISTS meter_readings CASCADE;
DROP TABLE IF EXISTS contracts CASCADE;
DROP TABLE IF EXISTS rooms CASCADE;
DROP TABLE IF EXISTS users CASCADE;
DROP FUNCTION IF EXISTS set_updated_at CASCADE;

CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    phone VARCHAR(15) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(100) NOT NULL,
    id_number_encrypted TEXT,
    id_number_hash CHAR(64) UNIQUE,
    id_number_last4 VARCHAR(4),
    role VARCHAR(20) NOT NULL DEFAULT 'TENANT',
    is_active BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_users_role CHECK (role IN ('ADMIN', 'TENANT')),
    CONSTRAINT check_users_id_number_hash CHECK (id_number_hash IS NULL OR id_number_hash ~ '^[0-9a-f]{64}$'),
    CONSTRAINT check_users_id_number_last4 CHECK (id_number_last4 IS NULL OR id_number_last4 ~ '^\d{4}$'),
    CONSTRAINT check_users_id_number_consistency CHECK (
        (id_number_encrypted IS NULL AND id_number_hash IS NULL AND id_number_last4 IS NULL)
        OR (id_number_encrypted IS NOT NULL AND id_number_hash IS NOT NULL AND id_number_last4 IS NOT NULL)
    )
);

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE rooms (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    room_name VARCHAR(50) UNIQUE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'AVAILABLE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_rooms_status CHECK (status IN ('AVAILABLE', 'OCCUPIED', 'MAINTENANCE'))
);

CREATE TRIGGER trg_rooms_updated_at
    BEFORE UPDATE ON rooms
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE contracts (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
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
    CONSTRAINT check_contracts_status CHECK (status IN ('ACTIVE', 'TERMINATED'))
);

CREATE UNIQUE INDEX unique_active_contract_per_room
    ON contracts (room_id)
    WHERE status = 'ACTIVE';

CREATE INDEX idx_contracts_room_id ON contracts (room_id);
CREATE INDEX idx_contracts_tenant_id ON contracts (tenant_id);
CREATE INDEX idx_contracts_status ON contracts (status);

CREATE TRIGGER trg_contracts_updated_at
    BEFORE UPDATE ON contracts
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE meter_readings (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    contract_id UUID NOT NULL REFERENCES contracts(id) ON DELETE RESTRICT,
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    billing_month VARCHAR(7) NOT NULL,
    reading_type VARCHAR(20) NOT NULL DEFAULT 'MONTHLY',
    electric_prev NUMERIC(10, 2) NOT NULL,
    electric_curr NUMERIC(10, 2) NOT NULL,
    water_prev NUMERIC(10, 2) NOT NULL,
    water_curr NUMERIC(10, 2) NOT NULL,
    is_billed BOOLEAN NOT NULL DEFAULT false,
    electric_photo_url TEXT,
    water_photo_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_meter_billing_month CHECK (billing_month ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    CONSTRAINT check_meter_reading_type CHECK (reading_type IN ('MONTHLY', 'CHECKOUT')),
    CONSTRAINT check_electric_index CHECK (electric_prev >= 0 AND electric_curr >= electric_prev),
    CONSTRAINT check_water_index CHECK (water_prev >= 0 AND water_curr >= water_prev),
    CONSTRAINT unique_contract_month_reading UNIQUE (contract_id, billing_month, reading_type)
);

CREATE INDEX idx_meter_readings_contract_id ON meter_readings (contract_id);
CREATE INDEX idx_meter_readings_room_id ON meter_readings (room_id);
CREATE INDEX idx_meter_readings_unbilled
    ON meter_readings (billing_month)
    WHERE is_billed = false;

CREATE TRIGGER trg_meter_readings_updated_at
    BEFORE UPDATE ON meter_readings
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE invoices (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    invoice_code VARCHAR(30) UNIQUE NOT NULL,
    contract_id UUID NOT NULL REFERENCES contracts(id) ON DELETE RESTRICT,
    meter_reading_id UUID UNIQUE REFERENCES meter_readings(id) ON DELETE RESTRICT,
    billing_month VARCHAR(7) NOT NULL,
    invoice_type VARCHAR(20) NOT NULL DEFAULT 'MONTHLY',
    room_fee BIGINT NOT NULL DEFAULT 0,
    electric_fee BIGINT NOT NULL DEFAULT 0,
    water_fee BIGINT NOT NULL DEFAULT 0,
    service_fee BIGINT NOT NULL DEFAULT 0,
    other_fee BIGINT NOT NULL DEFAULT 0,
    debt_from_prev BIGINT NOT NULL DEFAULT 0,
    deposit_deduction BIGINT NOT NULL DEFAULT 0,
    total_amount BIGINT NOT NULL,
    refund_amount BIGINT NOT NULL DEFAULT 0,
    paid_amount BIGINT NOT NULL DEFAULT 0,
    status VARCHAR(20) NOT NULL DEFAULT 'UNPAID',
    note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    paid_at TIMESTAMPTZ,

    CONSTRAINT check_invoices_billing_month CHECK (billing_month ~ '^\d{4}-(0[1-9]|1[0-2])$'),
    CONSTRAINT check_invoices_type CHECK (invoice_type IN ('MONTHLY', 'CHECKOUT')),
    CONSTRAINT check_invoices_amounts CHECK (
        room_fee >= 0
        AND electric_fee >= 0
        AND water_fee >= 0
        AND service_fee >= 0
        AND other_fee >= 0
        AND debt_from_prev >= 0
        AND deposit_deduction >= 0
        AND total_amount >= 0
        AND refund_amount >= 0
        AND paid_amount >= 0
    ),
    CONSTRAINT check_invoices_total_formula CHECK (
        total_amount = room_fee + electric_fee + water_fee + service_fee + other_fee + debt_from_prev - deposit_deduction
    ),
    CONSTRAINT check_invoices_refund_exclusive CHECK (NOT (total_amount > 0 AND refund_amount > 0)),
    CONSTRAINT check_invoices_paid_lte_total CHECK (paid_amount <= total_amount),
    CONSTRAINT check_invoices_status CHECK (status IN ('UNPAID', 'PARTIAL', 'PAID', 'CARRIED_OVER')),
    CONSTRAINT unique_contract_month_invoice UNIQUE (contract_id, billing_month, invoice_type)
);

CREATE INDEX idx_invoices_contract_id ON invoices (contract_id);
CREATE INDEX idx_invoices_billing_month ON invoices (billing_month);
CREATE INDEX idx_invoices_status ON invoices (status);

CREATE TRIGGER trg_invoices_updated_at
    BEFORE UPDATE ON invoices
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE payments (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    invoice_id UUID NOT NULL REFERENCES invoices(id) ON DELETE RESTRICT,
    amount BIGINT NOT NULL,
    payment_method VARCHAR(20) NOT NULL DEFAULT 'BANK_TRANSFER',
    transaction_ref VARCHAR(100),
    note TEXT,
    recorded_by UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    paid_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_payments_amount CHECK (amount > 0),
    CONSTRAINT check_payments_method CHECK (payment_method IN ('BANK_TRANSFER', 'CASH'))
);

CREATE INDEX idx_payments_invoice_id ON payments (invoice_id);
CREATE INDEX idx_payments_recorded_by ON payments (recorded_by);
CREATE INDEX idx_payments_paid_at ON payments (paid_at DESC);

CREATE TABLE maintenance_requests (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    room_id UUID NOT NULL REFERENCES rooms(id) ON DELETE RESTRICT,
    tenant_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    description TEXT NOT NULL,
    image_urls TEXT[] NOT NULL DEFAULT '{}',
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    resolution_note TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,

    CONSTRAINT check_maintenance_status CHECK (status IN ('PENDING', 'IN_PROGRESS', 'RESOLVED'))
);

CREATE INDEX idx_maintenance_requests_room_id ON maintenance_requests (room_id);
CREATE INDEX idx_maintenance_requests_tenant_id ON maintenance_requests (tenant_id);
CREATE INDEX idx_maintenance_requests_status ON maintenance_requests (status);

CREATE TRIGGER trg_maintenance_requests_updated_at
    BEFORE UPDATE ON maintenance_requests
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE notifications (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    type VARCHAR(30) NOT NULL,
    title VARCHAR(150) NOT NULL,
    message TEXT NOT NULL,
    reference_id UUID,
    is_read BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT check_notifications_type CHECK (
        type IN (
            'INVOICE_CREATED',
            'PAYMENT_RECORDED',
            'MAINTENANCE_CREATED',
            'MAINTENANCE_RESOLVED',
            'SYSTEM'
        )
    )
);

CREATE INDEX idx_notifications_user_id ON notifications (user_id, created_at DESC);
CREATE INDEX idx_notifications_user_unread
    ON notifications (user_id, created_at DESC)
    WHERE is_read = false;
