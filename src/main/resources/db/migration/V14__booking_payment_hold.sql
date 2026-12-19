-- Rename to the next free Flyway version, e.g. V42__booking_payment_hold.sql
-- (check src/main/resources/db/migration for the latest number).

-- End of the deposit window for a PENDING_PAYMENT booking.
-- NULL means "no deadline" (bookings staff created after verifying a payment).
ALTER TABLE bookings
    ADD COLUMN IF NOT EXISTS hold_expires_at timestamptz;

-- Lets the expiry job find overdue holds without scanning the table.
CREATE INDEX IF NOT EXISTS idx_bookings_hold_expiry
    ON bookings (hold_expires_at)
    WHERE status = 'PENDING_PAYMENT' AND hold_expires_at IS NOT NULL;

-- If an earlier migration put a CHECK constraint on bookings.status, extend it to allow 'EXPIRED'.
-- Find it with:  SELECT conname FROM pg_constraint WHERE conrelid = 'bookings'::regclass AND contype = 'c';
-- Not touched here because I have not seen that migration.

-- Payments table guards (unique receipt, one PENDING attempt per booking) are NOT written here:
-- I need Payment.java and the migration that created the table to use the exact column names.