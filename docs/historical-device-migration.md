# Historical device import: legacy Windows host to primary SentinelOps device

This runbook describes importing a SentinelOps JSONL/JSON export into an existing local SQLite database. It is designed for an authorized source device and a primary destination device. The importer is dry-run by default and never creates a replacement database.

## Safety model

- Keep the source export and all migration reports outside the Git working tree.
- Take a consistent SQLite backup before applying an import.
- Preserve the source hostname and the original event timestamp.
- Store the source database row ID as provenance; do not reuse it as the destination SQLite primary key.
- Do not delete source or destination rows. Exact duplicate rows can be marked and hidden from the unique-event view while remaining recoverable.
- Do not rerun detections against imported history as part of this importer.
- The importer only handles the records included in the supplied export. It cannot recover source operating-system events that were never exported.

## Required source files

Place these files in one private folder:

- `manifest.json`: identifies the source and intended destination.
- `events.jsonl`: one event object per line.
- `alerts.json`: an array of alert objects.

The manifest must identify the legacy source and the intended destination. All event and alert host fields must identify the source device.

## Dry run

From the repository root:

```powershell
python scripts/migrate_nvr_to_sandhya.py `
  --source-dir "<private-export-folder>" `
  --db "data/sentinelops.db" `
  --report "<private-report-folder>\migration-dry-run.json"
```

The command does not modify the database. Review eligible events, duplicates, conflicts, invalid rows, alert links and current destination counts.

## Apply

Only after the dry-run report contains no invalid records or unresolved conflicts:

```powershell
python scripts/migrate_nvr_to_sandhya.py `
  --source-dir "<private-export-folder>" `
  --db "data/sentinelops.db" `
  --backup-dir "<private-backup-folder>" `
  --report "<private-report-folder>\migration-apply.json" `
  --apply
```

The script creates and verifies a new SQLite backup before writing. It imports in a transaction, preserves source IDs in provenance columns, links an alert to an exact source event match where possible, and checks SQLite integrity after commit.

## Provenance fields

Events and alerts support:

- `source_device`: original host identity.
- `record_origin`: `historical_import`, `pre_existing_match`, `live`, or `pre_migration`.
- `source_record_id`: original row identifier from the source export.
- `imported_at`: UTC import time, separate from the original event timestamp.
- `import_batch_id`: stable identifier for this import batch.

Events additionally have an event fingerprint and non-destructive duplicate markers. Duplicate rows remain stored; the analyst timeline excludes rows marked as duplicates.

## Repeat-run validation

Run the same command without `--apply` after a successful import. It should report zero eligible new events and alerts, with the previously imported source IDs classified as already present. If it reports conflicts, stop and review the report rather than forcing the import.

## Live collection

The live collector should run once per source file. The collector now uses a stable event fingerprint and a database uniqueness constraint to prevent two concurrent watchers from inserting the same normalized event twice. When restarting a watcher after an interruption, use the existing stream file and the supported resume/start position deliberately; do not truncate the stream.

## Git hygiene

Do not commit any raw export, SQLite database, WAL/SHM file, backup, report, host event log, or secret. The repository ignores runtime contents under `data/`; keep exports and backup folders outside the repository as well.
