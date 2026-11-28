-- 0006: unblocking (openaim-nxb.46).
--
-- For a blocked buddy: the state it was in when blocked, so unblocking can
-- return it there. NULL in any other state, and for buddies blocked before
-- this migration.
ALTER TABLE buddies ADD COLUMN blocked_from TEXT
    CHECK (blocked_from IS NULL OR blocked_from IN ('pending_out', 'pending_in', 'accepted'));
