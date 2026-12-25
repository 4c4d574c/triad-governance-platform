-- In-flight managed operations can be cancelled when their requester or the
-- application is disabled; the application learns about it on its next call.
ALTER TABLE managed_operation
    ADD COLUMN cancel_requested boolean NOT NULL DEFAULT false,
    ADD COLUMN cancel_reason text NOT NULL DEFAULT '';

CREATE INDEX managed_operation_executing ON managed_operation (status, application_id, requester_id)
    WHERE status = 'executing';
