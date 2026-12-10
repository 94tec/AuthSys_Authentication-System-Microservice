-- Flyway migration (rename to the next free version, e.g. V12__mpesa_inbox_and_review.sql).
-- No BEGIN/COMMIT: Flyway wraps each migration in its own transaction.
--
-- PRE-FLIGHT (both must return 0 rows, or the unique indexes below will fail):
--   SELECT checkout_request_id, count(*) FROM payments
--    WHERE checkout_request_id IS NOT NULL GROUP BY 1 HAVING count(*) > 1;
--   SELECT mpesa_receipt_number, count(*) FROM payments
--    WHERE mpesa_receipt_number IS NOT NULL GROUP BY 1 HAVING count(*) > 1;

-- 1. New payment states: EXPIRED and REQUIRES_REVIEW
DO $$
DECLARE c record;
BEGIN
FOR c IN
SELECT conname FROM pg_constraint
WHERE conrelid = 'payments'::regclass AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE payments DROP CONSTRAINT %I', c.conname);
END LOOP;
END $$;

ALTER TABLE payments
    ADD CONSTRAINT payments_status_check
        CHECK (status IN ('PENDING','SUCCESS','FAILED','CANCELLED','EXPIRED','REQUIRES_REVIEW','REFUNDED'));

-- 2. Review and reconciliation bookkeeping
ALTER TABLE payments
    ADD COLUMN IF NOT EXISTS review_reason       varchar(300),
    ADD COLUMN IF NOT EXISTS last_reconciled_at  timestamptz,
    ADD COLUMN IF NOT EXISTS reconcile_attempts  integer NOT NULL DEFAULT 0;

-- 3. One Daraja request and one receipt can only ever back one payment
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_checkout_request
    ON payments (checkout_request_id) WHERE checkout_request_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_mpesa_receipt
    ON payments (mpesa_receipt_number) WHERE mpesa_receipt_number IS NOT NULL;

-- 4. Durable callback inbox: every callback is stored before Safaricom gets its 200
CREATE TABLE IF NOT EXISTS mpesa_callback_inbox (
                                                    id                   uuid         PRIMARY KEY DEFAULT gen_random_uuid(),
    received_at          timestamptz  NOT NULL DEFAULT now(),
    checkout_request_id  varchar(100),
    payload              text         NOT NULL,
    status               varchar(20)  NOT NULL DEFAULT 'RECEIVED'
    CHECK (status IN ('RECEIVED','PROCESSED','IGNORED','REVIEW')),
    attempts             integer      NOT NULL DEFAULT 0,
    last_error           varchar(500),
    processed_at         timestamptz
    );
CREATE INDEX IF NOT EXISTS idx_inbox_status_received ON mpesa_callback_inbox (status, received_at);
CREATE INDEX IF NOT EXISTS idx_inbox_checkout        ON mpesa_callback_inbox (checkout_request_id);