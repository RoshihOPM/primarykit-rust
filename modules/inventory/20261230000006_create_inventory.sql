CREATE TABLE inventory_warehouses (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    code TEXT NOT NULL CHECK (code ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    name TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 200),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (tenant_id, code),
    UNIQUE (tenant_id, id)
);

-- The CHECK is the last line of defence: a balance can never be negative or over-reserved.
CREATE TABLE inventory_balances (
    tenant_id TEXT NOT NULL,
    warehouse_id BIGINT NOT NULL,
    sku TEXT COLLATE "C" NOT NULL CHECK (sku ~ '^[A-Z0-9][A-Z0-9._-]{0,79}$'),
    on_hand BIGINT NOT NULL DEFAULT 0,
    reserved BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, warehouse_id, sku),
    FOREIGN KEY (tenant_id, warehouse_id) REFERENCES inventory_warehouses (tenant_id, id) ON DELETE RESTRICT,
    CONSTRAINT inventory_balances_bounds CHECK (reserved >= 0 AND reserved <= on_hand AND on_hand <= 1000000000000000)
);

CREATE TABLE inventory_reservations (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    reference TEXT NOT NULL CHECK (reference ~ '^[A-Za-z0-9:_./-]{1,120}$'),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'released', 'committed')),
    created_by BIGINT NOT NULL REFERENCES auth_users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    closed_at TIMESTAMPTZ,
    UNIQUE (tenant_id, reference),
    UNIQUE (tenant_id, id),
    CONSTRAINT inventory_reservations_closed CHECK ((status = 'active') = (closed_at IS NULL))
);

CREATE TABLE inventory_reservation_lines (
    tenant_id TEXT NOT NULL,
    reservation_id BIGINT NOT NULL,
    warehouse_id BIGINT NOT NULL,
    sku TEXT COLLATE "C" NOT NULL,
    quantity BIGINT NOT NULL CHECK (quantity BETWEEN 1 AND 1000000000000),
    PRIMARY KEY (reservation_id, warehouse_id, sku),
    FOREIGN KEY (tenant_id, reservation_id) REFERENCES inventory_reservations (tenant_id, id) ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, warehouse_id, sku) REFERENCES inventory_balances (tenant_id, warehouse_id, sku) ON DELETE RESTRICT
);

CREATE TABLE inventory_movements (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    warehouse_id BIGINT NOT NULL,
    sku TEXT COLLATE "C" NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('receive', 'issue', 'reserve', 'release', 'commit')),
    on_hand_delta BIGINT NOT NULL,
    reserved_delta BIGINT NOT NULL,
    reference TEXT CHECK (reference ~ '^[A-Za-z0-9:_./-]{1,120}$'),
    actor_user_id BIGINT NOT NULL REFERENCES auth_users(id) ON DELETE RESTRICT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, warehouse_id, sku) REFERENCES inventory_balances (tenant_id, warehouse_id, sku) ON DELETE RESTRICT,
    CONSTRAINT inventory_movements_nonzero CHECK (on_hand_delta <> 0 OR reserved_delta <> 0)
);
CREATE INDEX inventory_movements_balance_idx ON inventory_movements (tenant_id, warehouse_id, sku, id);

-- Append-only ledger. Owners/superusers can still disable triggers.
CREATE FUNCTION primarykit_reject_inventory_movement_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'inventory_movements is append-only' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER inventory_movements_reject_update_delete
    BEFORE UPDATE OR DELETE ON inventory_movements
    FOR EACH ROW EXECUTE FUNCTION primarykit_reject_inventory_movement_mutation();
CREATE TRIGGER inventory_movements_reject_truncate
    BEFORE TRUNCATE ON inventory_movements
    FOR EACH STATEMENT EXECUTE FUNCTION primarykit_reject_inventory_movement_mutation();
