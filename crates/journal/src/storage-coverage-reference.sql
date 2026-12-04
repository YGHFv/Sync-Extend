CREATE TABLE coverage_reference (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    space TEXT NOT NULL REFERENCES owner(space),
    device TEXT NOT NULL,
    reference_ms INTEGER NOT NULL CHECK(reference_ms>0)
) STRICT;
CREATE TRIGGER coverage_reference_insert BEFORE INSERT ON coverage_reference
WHEN EXISTS(SELECT 1 FROM coverage_reference)
OR NOT EXISTS(SELECT 1 FROM owner WHERE space=NEW.space AND device=NEW.device)
OR NOT sync_storage_reference_issue(NEW.space,NEW.device,NEW.reference_ms)
BEGIN SELECT RAISE(ABORT,'private storage reference admission'); END;
CREATE TRIGGER coverage_reference_update BEFORE UPDATE ON coverage_reference
WHEN NEW.singleton!=OLD.singleton OR NEW.space!=OLD.space OR NEW.device!=OLD.device
OR NEW.reference_ms<=OLD.reference_ms
OR NOT sync_storage_reference_issue(NEW.space,NEW.device,NEW.reference_ms)
BEGIN SELECT RAISE(ABORT,'monotonic private storage reference admission'); END;
CREATE TRIGGER coverage_reference_delete BEFORE DELETE ON coverage_reference
BEGIN SELECT RAISE(ABORT,'retained storage reference'); END;
PRAGMA user_version=2;
