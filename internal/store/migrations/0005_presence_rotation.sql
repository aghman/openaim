-- 0005: presence key rotation (openaim-nxb.29). Times are unix milliseconds.
--
-- A buddy's previous presence key, kept for decrypting only, until
-- prev_presence_until: their beacons sealed before they rotated may still be
-- in flight when the BUDDY_ACCEPT carrying the new key arrives (design §5.1,
-- spec/wire.md §11.6). NULL when there is none.
ALTER TABLE buddy_peer ADD COLUMN prev_presence_key BLOB
    CHECK (prev_presence_key IS NULL OR length(prev_presence_key) = 32);
ALTER TABLE buddy_peer ADD COLUMN prev_presence_until INTEGER;
