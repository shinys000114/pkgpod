-- SPDX-License-Identifier: AGPL-3.0-only
SELECT d.seq, d.delivery_id, json_extract(d.payload,'$.event'),
       json_extract(d.payload,'$.created_at'),
       CASE WHEN d.delivered_at IS NOT NULL THEN 'delivered'
            WHEN s.target IS NULL THEN 'paused'
            WHEN a.finished_at IS NULL AND a.started_at + ?1 > unixepoch() THEN 'sending'
            WHEN d.next_attempt IS NOT NULL THEN 'pending'
            ELSE 'failed' END,
       d.attempts, d.next_attempt, d.delivered_at, coalesce(json_extract(d.payload,'$._body'),d.payload)
FROM webhook_deliveries d
LEFT JOIN webhook_subscription s ON s.target=d.target
LEFT JOIN webhook_attempts a ON a.seq=d.seq AND a.attempt=d.attempts
