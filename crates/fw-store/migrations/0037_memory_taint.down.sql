DROP TABLE IF EXISTS memory_declassifications;
DROP TABLE IF EXISTS memory_labels;
ALTER TABLE tools DROP COLUMN IF EXISTS source, DROP COLUMN IF EXISTS memory;
