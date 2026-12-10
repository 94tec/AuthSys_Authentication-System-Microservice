-- lifecycle-and-passport.sql  (PostgreSQL)
-- Run BEFORE deploying the matching code, and after payments-hardening.sql. Safe to re-run.
-- Take a backup first (Neon: create a branch or snapshot).


------------------------------------------------------------------
-- 1. Passport numbers: room for AES-GCM ciphertext (~111 chars)
------------------------------------------------------------------
ALTER TABLE booking_travelers ALTER COLUMN passport_number TYPE varchar(255);

------------------------------------------------------------------
-- 2. Quote status: new values SUPERSEDED and WITHDRAWN
--    Hibernate 6 creates CHECK constraints for @Enumerated(STRING) columns; an old
--    constraint would reject the new values, so drop it and recreate it.
------------------------------------------------------------------
DO $$
DECLARE c record;
BEGIN
FOR c IN
SELECT conname FROM pg_constraint
WHERE conrelid = 'enquiry_quotes'::regclass
          AND contype = 'c'
          AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE enquiry_quotes DROP CONSTRAINT %I', c.conname);
END LOOP;
END $$;

ALTER TABLE enquiry_quotes
    ADD CONSTRAINT enquiry_quotes_status_check
        CHECK (status IN ('DRAFT','SENT','ACCEPTED','DECLINED','EXPIRED','SUPERSEDED','WITHDRAWN'));

------------------------------------------------------------------
-- 3. Enquiry status: new value ACCEPTED
--    !! Replace 'tour_enquiries' with your real enquiries table name if different.
--    Find it with:  select table_name from information_schema.tables where table_name like '%enquir%';
------------------------------------------------------------------
DO $$
DECLARE
tbl text := 'tour_enquiries';
    c record;
BEGIN
    IF to_regclass(tbl) IS NULL THEN
        RAISE NOTICE 'Table % not found: set the real enquiries table name in this block and re-run', tbl;
        RETURN;
END IF;

FOR c IN
SELECT conname FROM pg_constraint
WHERE conrelid = to_regclass(tbl)
  AND contype = 'c'
  AND pg_get_constraintdef(oid) ILIKE '%status%'
    LOOP
        EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', tbl, c.conname);
END LOOP;

EXECUTE format(
        'ALTER TABLE %I ADD CONSTRAINT %I CHECK (status IN (''NEW'',''CONTACTED'',''QUOTED'',''ACCEPTED'',''CONVERTED'',''COMPLETED'',''LOST'',''ARCHIVED''))',
        tbl, tbl || '_status_check');
END $$;