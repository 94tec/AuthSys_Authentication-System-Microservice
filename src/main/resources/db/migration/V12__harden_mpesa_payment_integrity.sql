-- V12__harden_mpesa_payment_integrity.sql

CREATE UNIQUE INDEX IF NOT EXISTS uq_payment_mpesa_receipt
    ON payments (mpesa_receipt_number)
    WHERE mpesa_receipt_number IS NOT NULL;