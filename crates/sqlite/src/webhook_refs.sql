-- SPDX-License-Identifier: AGPL-3.0-only
-- Deletion can refer to either a label or branch. Preserve the exact action.
CREATE TRIGGER IF NOT EXISTS webhook_ref AFTER INSERT ON ref_log BEGIN
    INSERT INTO webhook_deliveries(target, payload)
    SELECT s.target, json_object(
        'event', CASE WHEN NEW.action IN ('label','move','fixed')
                      THEN 'label.changed' ELSE 'reference.changed' END,
        'delivery_id', lower(hex(randomblob(16))),
        'repo', r.name,
        'ref_seq', NEW.seq,
        'action', NEW.action,
        'name', NEW.name,
        'previous', NEW.previous,
        'version', NEW.version,
        'created_at', NEW.created_at
    )
    FROM webhook_subscription s JOIN repositories r ON r.id = NEW.repo
    WHERE s.all_events;
END;
