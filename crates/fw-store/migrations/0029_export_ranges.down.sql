DROP FUNCTION fw_expired_approvals();
ALTER TABLE export_sink_cursors
    DROP COLUMN in_flight_first,
    DROP COLUMN in_flight_last,
    DROP COLUMN checkpoint_seq;
