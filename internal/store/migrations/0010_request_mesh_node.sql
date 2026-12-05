-- 0010: buddy requests over the mesh (openaim-2zy.13). The Meshtastic node
-- number a request goes to as a mesh DM, from the invite link it was made
-- from (its m parameter), or NULL: then a request that goes by mesh is
-- broadcast on the OpenAIM channel. Never 0 or the broadcast address.
ALTER TABLE request_out ADD COLUMN mesh_node INTEGER
    CHECK (mesh_node IS NULL OR mesh_node BETWEEN 1 AND 4294967294);
