
ALTER TABLE payments
    ADD COLUMN charge_amount NUMERIC(12, 0),
    ADD COLUMN charge_currency VARCHAR(3) DEFAULT 'KES',
    ADD COLUMN fx_market_rate NUMERIC(18, 8),
    ADD COLUMN fx_applied_rate NUMERIC(18, 8),
    ADD COLUMN fx_rate_as_of TIMESTAMP WITH TIME ZONE,
    ADD COLUMN fx_quoted_at TIMESTAMP WITH TIME ZONE,
    ADD COLUMN fx_valid_until TIMESTAMP WITH TIME ZONE,
    ADD COLUMN fx_source VARCHAR(100);

-- Existing payments were KES-only, so their recorded amount
-- is also their original M-Pesa charge.
UPDATE payments
SET charge_amount = amount,
    charge_currency = 'KES'
WHERE charge_amount IS NULL;

ALTER TABLE payments
    ALTER COLUMN charge_amount SET NOT NULL,
ALTER COLUMN charge_currency SET NOT NULL,
    ALTER COLUMN charge_currency SET DEFAULT 'KES';
