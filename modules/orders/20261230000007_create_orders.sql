CREATE TABLE orders (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9-]{0,79}$'),
    owner_user_id BIGINT NOT NULL REFERENCES auth_users(id) ON DELETE RESTRICT,
    status TEXT NOT NULL DEFAULT 'placed' CHECK (status IN ('placed', 'paid', 'fulfilled', 'cancelled')),
    currency TEXT NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
    total_minor BIGINT NOT NULL CHECK (total_minor BETWEEN 0 AND 9000000000000000),
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX orders_owner_idx ON orders (tenant_id, owner_user_id, id);
CREATE INDEX orders_tenant_idx ON orders (tenant_id, id);

CREATE TABLE order_lines (
    order_id BIGINT NOT NULL REFERENCES orders(id) ON DELETE RESTRICT,
    line_no INTEGER NOT NULL CHECK (line_no BETWEEN 1 AND 100),
    sku TEXT NOT NULL CHECK (sku ~ '^[A-Z0-9][A-Z0-9._-]{0,79}$'),
    title TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 200),
    quantity BIGINT NOT NULL CHECK (quantity BETWEEN 1 AND 1000000),
    unit_price_minor BIGINT NOT NULL CHECK (unit_price_minor BETWEEN 0 AND 1000000000000),
    line_total_minor BIGINT NOT NULL CHECK (line_total_minor = quantity * unit_price_minor),
    PRIMARY KEY (order_id, line_no),
    UNIQUE (order_id, sku)
);

-- Order lines are immutable snapshots. Owners/superusers can still disable triggers.
CREATE FUNCTION primarykit_reject_order_line_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'order_lines is append-only' USING ERRCODE = '42501';
END;
$$;
CREATE TRIGGER order_lines_reject_update_delete
    BEFORE UPDATE OR DELETE ON order_lines
    FOR EACH ROW EXECUTE FUNCTION primarykit_reject_order_line_mutation();
CREATE TRIGGER order_lines_reject_truncate
    BEFORE TRUNCATE ON order_lines
    FOR EACH STATEMENT EXECUTE FUNCTION primarykit_reject_order_line_mutation();
