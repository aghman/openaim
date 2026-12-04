-- 0008: mesh routes in the send policy (openaim-2zy.5). An outbox entry's
-- latest send may now have gone over the mesh, so sent_route also allows
-- 'mesh' (a mesh DM or a mesh broadcast). SQLite can't change a CHECK in
-- place: the column is copied out, dropped, re-added with the wider CHECK
-- and copied back.
ALTER TABLE outbox ADD COLUMN sent_route_old TEXT;
UPDATE outbox SET sent_route_old = sent_route;
ALTER TABLE outbox DROP COLUMN sent_route;
ALTER TABLE outbox ADD COLUMN sent_route TEXT CHECK (sent_route IS NULL OR sent_route IN ('direct', 'relay', 'mesh'));
UPDATE outbox SET sent_route = sent_route_old;
ALTER TABLE outbox DROP COLUMN sent_route_old;
