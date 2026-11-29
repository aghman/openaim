-- 0007: rendezvous record seqs (openaim-nxb.57).
--
-- The last seq the publisher signed per DHT key (spec/dht-records.md), so a
-- restart with the clock stepped back still signs above the records it put
-- before. A key is for one UTC day (days since the OpenAIM epoch); entries
-- are pruned two days after their day.
CREATE TABLE rendezvous_seqs (
    dht_key TEXT    PRIMARY KEY,
    day     INTEGER NOT NULL,
    seq     INTEGER NOT NULL CHECK (seq >= 0)
) WITHOUT ROWID;
CREATE INDEX rendezvous_seqs_by_day ON rendezvous_seqs (day);
