-- Recovery passwords must never be stored. Older versions wrote the generated
-- plaintext password into recovery_request.result; replace it with a
-- non-secret summary. The password itself cannot be recovered and should be
-- rotated if it was ever used.
UPDATE recovery_request
SET result = '口令已重置'
WHERE kind = 'reset_login' AND result LIKE '新口令%';
