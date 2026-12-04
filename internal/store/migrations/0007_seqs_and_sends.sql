-- 0007: rendezvous record seqs (openaim-nxb.57) and what the outbox knows
-- about sends (openaim-nxb.53). Times are unix milliseconds.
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

-- When a message's frames first went out, so the ACK latency covers messages
-- resumed after a restart; NULL until then (and for messages sent before
-- this migration). And the route of its latest send ('direct' or 'relay'),
-- for the delivery metrics' route label; NULL when unknown.
ALTER TABLE outbox ADD COLUMN first_sent_at INTEGER;
ALTER TABLE outbox ADD COLUMN sent_route TEXT CHECK (sent_route IS NULL OR sent_route IN ('direct', 'relay'));
