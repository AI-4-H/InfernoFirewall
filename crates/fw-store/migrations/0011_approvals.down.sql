DROP FUNCTION fw_claim_notifications(integer, integer);
DROP FUNCTION fw_expire_approvals();
DROP TABLE approval_notifications;
DROP TABLE approval_notifiers;
ALTER TABLE session_config DROP COLUMN approval_ttl_secs;
DROP TRIGGER approvals_guard ON approvals;
DROP FUNCTION approvals_guard();
DROP INDEX approvals_open_expiry_idx;
DROP INDEX approvals_list_idx;
DROP INDEX approvals_one_open_idx;
ALTER TABLE approvals DROP CONSTRAINT approvals_decided_consistent;
ALTER TABLE approvals DROP CONSTRAINT approvals_no_self_approval;
ALTER TABLE approvals
    DROP COLUMN args, DROP COLUMN call_id, DROP COLUMN requested_by, DROP COLUMN reason_code,
    DROP COLUMN reason, DROP COLUMN decider_id, DROP COLUMN decision_note, DROP COLUMN consumed_at;
GRANT DELETE ON approvals TO fw_app;
