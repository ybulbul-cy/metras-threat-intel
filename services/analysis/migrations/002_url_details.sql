-- Extra URL result fields: Unicode host form, PSL version, whether any network lookup was made, and the
-- "indicators only" note that must accompany every URL verdict.
ALTER TABLE url_results ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb;
