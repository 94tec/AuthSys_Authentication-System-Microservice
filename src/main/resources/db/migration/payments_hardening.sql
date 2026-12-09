-- payments-hardening.sql  (PostgreSQL)
-- Run BEFORE deploying the matching code. Safe to re-run.
-- Table names assume enquiry_quotes and payment_submissions; adjust if you renamed them.

------------------------------------------------------------------
-- 0. PRE-FLIGHT: run these two SELECTs first. Both must return 0 rows.
------------------------------------------------------------------
-- Duplicate transaction codes among non-rejected claims (the unique index below would fail):
--   SELECT channel, upper(btrim(reference_code)) AS code, count(*)
--   FROM payment_submissions
--   WHERE status <> 'REJECTED'
--   GROUP BY 1, 2 HAVING count(*) > 1;
--
-- More than one pending claim for the same quote:
--   SELECT quote_id, count(*) FROM payment_submissions
--   WHERE status = 'PENDING_VERIFICATION' GROUP BY 1 HAVING count(*) > 1;
--
-- If either returns rows, reject or fix the extra claims first.

BEGIN;

------------------------------------------------------------------
-- 1. Quotes: human reference + who created / sent them
------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS quote_number_seq START 1001;

ALTER TABLE enquiry_quotes
    ADD COLUMN IF NOT EXISTS quote_number         varchar(24),
    ADD COLUMN IF NOT EXISTS created_by_admin_id  varchar(128),
    ADD COLUMN IF NOT EXISTS sent_by_admin_id     varchar(128);

-- Backfill existing quotes in creation order
WITH ordered AS (
    SELECT id, created_date
    FROM enquiry_quotes
    WHERE quote_number IS NULL
    ORDER BY created_date
)
UPDATE enquiry_quotes q
SET quote_number = 'DMC-Q-' || to_char(o.created_date, 'YYYY') || '-' ||
                   lpad(nextval('quote_number_seq')::text, 5, '0')
FROM ordered o
WHERE q.id = o.id;

ALTER TABLE enquiry_quotes ALTER COLUMN quote_number SET NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_enquiry_quotes_number ON enquiry_quotes (quote_number);

------------------------------------------------------------------
-- 2. Payment submissions: verified amount + note
------------------------------------------------------------------
ALTER TABLE payment_submissions
    ADD COLUMN IF NOT EXISTS verified_amount    numeric(12,2),
    ADD COLUMN IF NOT EXISTS verification_note  varchar(500);

-- Historical verified rows: the claimed amount is all we have on record
UPDATE payment_submissions
SET verified_amount = amount_paid
WHERE status = 'VERIFIED' AND verified_amount IS NULL;

-- Normalise existing codes to match what the service now stores
UPDATE payment_submissions
SET reference_code = upper(btrim(reference_code))
WHERE reference_code <> upper(btrim(reference_code));

------------------------------------------------------------------
-- 3. Fraud guards enforced by the database itself
------------------------------------------------------------------
-- One live claim per transaction code per channel (rejected claims may be re-submitted)
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_sub_active_ref
    ON payment_submissions (channel, upper(reference_code))
    WHERE status <> 'REJECTED';

-- At most one pending claim per quote
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_sub_one_pending
    ON payment_submissions (quote_id)
    WHERE status = 'PENDING_VERIFICATION';

COMMIT;