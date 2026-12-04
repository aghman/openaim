-- 0009: mesh presence beacons (openaim-2zy.4, spec/wire.md §12).
--
-- A buddy's beacon key: the public key their beacons are signed with,
-- which came in the same BUDDY_ACCEPT as presence_key and is paired with it
-- (§12.4). NULL when their accept carried none (then none of their beacons
-- is accepted). prev_beacon_key goes with prev_presence_key and lasts as
-- long (until prev_presence_until).
ALTER TABLE buddy_peer ADD COLUMN beacon_key BLOB
    CHECK (beacon_key IS NULL OR length(beacon_key) = 32);
ALTER TABLE buddy_peer ADD COLUMN prev_beacon_key BLOB
    CHECK (prev_beacon_key IS NULL OR length(prev_beacon_key) = 32);

-- The timestamp (OpenAIM-epoch seconds) of the newest beacon accepted from
-- each buddy (§12.6 step 6): the replay and dedup rule for beacons. Kept
-- across key rotations; gone with the buddy.
CREATE TABLE beacon_newest (
    buddy_id INTEGER PRIMARY KEY REFERENCES buddies (id) ON DELETE CASCADE,
    ts       INTEGER NOT NULL CHECK (ts >= 0)
);
