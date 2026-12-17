-- SPDX-License-Identifier: AGPL-3.0-only
-- Do not poll mutable pointers or timestamps. One observation per committed
-- transition, including a successful no-op job which creates no version.
ALTER TABLE webhook_subscription ADD COLUMN all_events INTEGER NOT NULL
    DEFAULT 0 CHECK (all_events IN (0, 1));

CREATE TRIGGER webhook_job AFTER INSERT ON jobs BEGIN
    INSERT INTO webhook_deliveries(target, payload)
    SELECT s.target, json_object(
        'event', 'job.completed',
        'delivery_id', lower(hex(randomblob(16))),
        'repo', r.name,
        'request_id', NEW.request_id,
        'version', NEW.version,
        'rollback_from', NEW.rollback_from,
        'created_at', NEW.created_at
    )
    FROM webhook_subscription s JOIN repositories r ON r.id = NEW.repo
    WHERE s.all_events;
END;

CREATE TRIGGER webhook_channel AFTER INSERT ON channel_history BEGIN
    INSERT INTO webhook_deliveries(target, payload)
    SELECT s.target, json_object(
        'event', 'channel.changed',
        'delivery_id', lower(hex(randomblob(16))),
        'channel', NEW.name,
        'generation', NEW.generation,
        'bundle', NEW.bundle,
        'digest', b.digest,
        'created_at', NEW.created_at
    )
    FROM webhook_subscription s JOIN bundles b ON b.name = NEW.bundle
    WHERE s.all_events;
END;

CREATE TRIGGER webhook_operation AFTER UPDATE OF receipt ON operation_plans
WHEN OLD.receipt IS NULL AND NEW.receipt IS NOT NULL BEGIN
    INSERT INTO webhook_deliveries(target, payload)
    SELECT s.target, json_object(
        'event', 'operation.completed',
        'delivery_id', lower(hex(randomblob(16))),
        'plan_id', NEW.id,
        'request_id', NEW.request_id,
        'action', json_extract(NEW.preview, '$.input.action'),
        'target', json_extract(NEW.preview, '$.input.target'),
        'version', json_extract(NEW.receipt, '$.version'),
        'created_at', json_extract(NEW.receipt, '$.applied_at')
    )
    FROM webhook_subscription s WHERE s.all_events;
END;
