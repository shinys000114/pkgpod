-- SPDX-License-Identifier: AGPL-3.0-only
-- Only a future switch grants a grace period. The retirement time of an
-- already inactive v6 generation is unknown, so it stays private.
ALTER TABLE releases ADD COLUMN retain_until INTEGER;
CREATE INDEX retained_releases ON releases(host, retain_until)
    WHERE retain_until IS NOT NULL;
