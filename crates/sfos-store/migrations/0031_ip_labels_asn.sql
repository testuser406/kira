-- Allow labels learned from the network (AS) owner and redo earlier unresolved lookups.
ALTER TABLE ip_labels DROP CONSTRAINT IF EXISTS ip_labels_source_check;
ALTER TABLE ip_labels ADD CONSTRAINT ip_labels_source_check CHECK (source IN ('web', 'ptr', 'asn', 'manual'));
DELETE FROM ip_labels WHERE source = 'ptr' AND category LIKE 'Unclassified%';
