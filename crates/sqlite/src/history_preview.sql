-- SPDX-License-Identifier: AGPL-3.0-only
-- Walk the requested first-parent chain, never the global version sequence.
WITH RECURSIVE lineage(v) AS (
    SELECT ?2 UNION ALL SELECT a.parent FROM lineage l JOIN ancestry a ON a.repo=?1 AND a.version=l.v
), pinned(v,reason) AS (
    SELECT version,'reference' FROM repo_refs WHERE repo=?1
    UNION ALL SELECT version,'branch_trash' FROM branch_trash WHERE repo=?1 AND restored_at IS NULL
    UNION ALL SELECT version,'bundle' FROM bundle_pins WHERE repo=?1
    UNION ALL SELECT version,'share' FROM shares WHERE repo=?1 AND revoked_at IS NULL AND expires_at>unixepoch()
    UNION ALL SELECT source_version,'distribution' FROM releases WHERE repo=?1 AND (active OR retain_until>unixepoch())
    UNION ALL SELECT source_version,'group' FROM group_members WHERE member=?1
    UNION ALL SELECT source_version,'fork' FROM fork_origins WHERE source=?1
    UNION ALL SELECT branch_version,'merge' FROM merge_parents WHERE branch=?1
    UNION ALL SELECT parent_version,'merge' FROM merge_parents WHERE repo=?1
    UNION ALL SELECT merged,'merge' FROM ancestry WHERE repo=?1 AND merged IS NOT NULL
    UNION ALL SELECT target,'rollback' FROM rollback_plans p WHERE repo=?1 AND expires_at>unixepoch()
        AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.repo=p.repo AND j.request_id=p.request_id)
), protections AS (
    SELECT v,min(reason) AS reason FROM pinned GROUP BY v
)
SELECT l.v,j.created_at,
    CASE WHEN r.approval_required THEN 'approval_required'
         WHEN s.archived THEN 'archive'
         WHEN EXISTS(SELECT 1 FROM operation_plans WHERE receipt IS NULL AND expires_at>unixepoch()
              AND json_extract(preview,'$.input.target')=r.name) THEN 'operation'
         ELSE q.reason END,
    e.sha256 IS NOT p.sha256 OR e.size IS NOT p.size,
    ?3='' OR e.sha256 IS NOT NULL
FROM lineage l JOIN ancestry a ON a.repo=?1 AND a.version=l.v
JOIN repositories r ON r.id=a.repo
JOIN versions v ON v.repo=a.repo AND v.version=l.v
JOIN jobs j ON j.repo=v.repo AND j.request_id=v.request_id
LEFT JOIN repository_settings s ON s.repo=r.id
LEFT JOIN protections q ON q.v=l.v
LEFT JOIN entries e ON e.repo=a.repo AND e.path=?3 AND e.version<=l.v AND (e.until IS NULL OR e.until>l.v)
LEFT JOIN entries p ON p.repo=a.repo AND p.path=?3 AND p.version<=a.parent AND (p.until IS NULL OR p.until>a.parent)
ORDER BY l.v DESC
