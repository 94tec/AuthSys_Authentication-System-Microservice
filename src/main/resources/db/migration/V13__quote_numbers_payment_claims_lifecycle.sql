-- Folds in payments_hardening.sql and lifecycle-and-passport.sql as a proper versioned migration.

-- 1. Quotes: human reference + who created/sent them
CREATE SEQUENCE IF NOT EXISTS quote_number_seq START 1001;

ALTER TABLE enquiry_quotes
    ADD COLUMN IF NOT EXISTS quote_number        varchar(24),
    ADD COLUMN IF NOT EXISTS created_by_admin_id varchar(128),
    ADD COLUMN IF NOT EXISTS sent_by_admin_id    varchar(128);

WITH ordered AS (
    SELECT id, created_date FROM enquiry_quotes WHERE quote_number IS NULL ORDER BY created_date
)
UPDATE enquiry_quotes q
SET quote_number = 'DMC-Q-' || to_char(o.created_date, 'YYYY') || '-' ||
                   lpad(nextval('quote_number_seq')::text, 5, '0')
FROM ordered o
WHERE q.id = o.id;

ALTER TABLE enquiry_quotes ALTER COLUMN quote_number SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_enquiry_quotes_number ON enquiry_quotes (quote_number);

-- 2. Payment submissions: verified amount + note, normalised codes, one live claim per code
ALTER TABLE payment_submissions
    ADD COLUMN IF NOT EXISTS verified_amount   numeric(12,2),
    ADD COLUMN IF NOT EXISTS verification_note varchar(500);

UPDATE payment_submissions SET verified_amount = amount_paid
WHERE status = 'VERIFIED' AND verified_amount IS NULL;

UPDATE payment_submissions SET reference_code = upper(btrim(reference_code))
WHERE reference_code <> upper(btrim(reference_code));

CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_sub_active_ref
    ON payment_submissions (channel, upper(reference_code))
    WHERE status <> 'REJECTED';
-- (one pending claim per quote already exists from V10: uq_payment_submission_pending_per_quote)

-- 3. Passport numbers: room for AES-GCM ciphertext
ALTER TABLE booking_travelers ALTER COLUMN passport_number TYPE varchar(255);

-- 4. New status values: quotes (SUPERSEDED, WITHDRAWN) and enquiries (ACCEPTED)
DO $$
    DECLARE c record;
    BEGIN
        FOR c IN SELECT conname FROM pg_constraint
                 WHERE conrelid = 'enquiry_quotes'::regclass AND contype = 'c'
                   AND pg_get_constraintdef(oid) ILIKE '%status%'
            LOOP
                EXECUTE format('ALTER TABLE enquiry_quotes DROP CONSTRAINT %I', c.conname);
            END LOOP;

        FOR c IN SELECT conname FROM pg_constraint
                 WHERE conrelid = 'tour_enquiries'::regclass AND contype = 'c'
                   AND pg_get_constraintdef(oid) ILIKE '%status%'
            LOOP
                EXECUTE format('ALTER TABLE tour_enquiries DROP CONSTRAINT %I', c.conname);
            END LOOP;
    END $$;

ALTER TABLE enquiry_quotes
    ADD CONSTRAINT enquiry_quotes_status_check
        CHECK (status IN ('DRAFT','SENT','ACCEPTED','DECLINED','EXPIRED','SUPERSEDED','WITHDRAWN'));

ALTER TABLE tour_enquiries
    ADD CONSTRAINT tour_enquiries_status_check
        CHECK (status IN ('NEW','CONTACTED','QUOTED','ACCEPTED','CONVERTED','COMPLETED','LOST','ARCHIVED'));