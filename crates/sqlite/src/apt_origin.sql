-- SPDX-License-Identifier: AGPL-3.0-only
-- Version 17. A hosted version can be republished with a different policy.
-- Retain the particular generation seen at fork time. Older forks can be
-- backfilled only when there is an unambiguous matching generation.
ALTER TABLE fork_origins ADD COLUMN apt_release INTEGER REFERENCES releases(id);
UPDATE fork_origins AS f SET apt_release = (
    SELECT CASE WHEN count(*) = 1 THEN max(d.id) END
      FROM releases d JOIN versions v ON v.repo = f.repo AND v.version = 1
      JOIN jobs j ON j.repo=v.repo AND j.request_id=v.request_id
     WHERE d.repo = f.source AND d.source_version = f.source_version
       AND d.created_at <= j.created_at AND json_extract(d.config, '$.format') = 'deb'
);
