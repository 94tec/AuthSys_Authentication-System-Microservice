ALTER TABLE tour_enquiries
    ADD COLUMN utm_source VARCHAR(100),
  ADD COLUMN utm_medium VARCHAR(100),
  ADD COLUMN utm_campaign VARCHAR(100),
  ADD COLUMN utm_content VARCHAR(100),
  ADD COLUMN referrer VARCHAR(255),
  ADD COLUMN landing_page VARCHAR(255);