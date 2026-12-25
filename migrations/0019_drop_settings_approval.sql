-- The dedicated settings-approval channel is replaced by the generic managed
-- operation protocol; in-flight work now runs through managed_operation.
DROP TABLE settings_approval;
