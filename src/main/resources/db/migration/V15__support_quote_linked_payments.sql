-- Allow payments before a booking exists.
ALTER TABLE payments
    ALTER COLUMN booking_id DROP NOT NULL;

-- Add quote relationship.
ALTER TABLE payments
    ADD COLUMN quote_id UUID;

CREATE INDEX idx_payment_quote
    ON payments (quote_id);

-- Link payment to its quote.
ALTER TABLE payments
    ADD CONSTRAINT fk_payment_quote
        FOREIGN KEY (quote_id)
            REFERENCES enquiry_quotes(id);

-- Every payment must belong to exactly one target.
ALTER TABLE payments
    ADD CONSTRAINT chk_payment_exactly_one_target
        CHECK (
            (booking_id IS NOT NULL AND quote_id IS NULL)
                OR
            (booking_id IS NULL AND quote_id IS NOT NULL)
            );