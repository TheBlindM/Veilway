-- A folder mapping selects a remote subtree. The target is an existing local
-- parent, never a name to be resolved again after a rename.
CREATE TABLE resource_sync_folder_mappings (
    source_id TEXT NOT NULL REFERENCES resource_sync_sources(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    destination_group_id TEXT REFERENCES application_groups(id) ON DELETE RESTRICT,
    PRIMARY KEY (source_id, organization_id, source_node_id)
);
CREATE INDEX idx_resource_sync_folder_destinations
    ON resource_sync_folder_mappings(destination_group_id);

-- Retain the IDs of materialized nodes across moves and temporary departures
-- from scope. Removing a source detaches its groups, never deletes them.
CREATE TABLE resource_sync_folders (
    source_id TEXT NOT NULL REFERENCES resource_sync_sources(id) ON DELETE CASCADE,
    organization_id TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    group_id TEXT NOT NULL UNIQUE REFERENCES application_groups(id) ON DELETE CASCADE,
    PRIMARY KEY (source_id, organization_id, source_node_id)
);
ALTER TABLE application_sync_bindings
    ADD COLUMN out_of_scope INTEGER NOT NULL DEFAULT 0
    CHECK (out_of_scope IN (0, 1));
