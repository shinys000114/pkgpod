-- SPDX-License-Identifier: AGPL-3.0-only
-- Preview and rollback consider only paths touched in the interval. Look up
-- each endpoint independently, including tombstones. A transient addition
-- followed by removal (or a restore to the same digest) produces no delta.
WITH modified AS (
    SELECT DISTINCT path FROM entries
    WHERE repo = ?1 AND version > min(?2, ?3) AND version <= max(?2, ?3)
)
SELECT d.path AS path, a.sha256 AS old_hash, a.size AS old_size,
       b.sha256 AS new_hash, b.size AS new_size
FROM modified d
LEFT JOIN entries a ON a.repo = ?1 AND a.path = d.path AND a.version = (
    SELECT max(version) FROM entries WHERE repo = ?1 AND path = d.path AND version <= ?2
)
LEFT JOIN entries b ON b.repo = ?1 AND b.path = d.path AND b.version = (
    SELECT max(version) FROM entries WHERE repo = ?1 AND path = d.path AND version <= ?3
)
WHERE a.sha256 IS NOT b.sha256 OR a.size IS NOT b.size
