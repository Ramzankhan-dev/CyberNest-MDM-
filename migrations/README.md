# Database migrations (Supabase / PostgreSQL)

All SQL scripts live here. Run them in the **Supabase SQL Editor**.

## Existing database (Supabase, already live)
Everything up to `030_…` has already been applied. After that, run each new
file once, in order: `031_add_security_hardening.sql` (before deploying the
security update), then `032_drop_api_keys.sql` (after deploying the backend
that no longer uses API keys), then `033_add_policy_templates.sql` (before
deploying the Policy Templates update), then `034_add_pre_approved_devices.sql`
(before deploying the Pre-Approved Devices update), then `035_unique_device_name.sql`
(before deploying the unique Device Name update). Every script uses `IF NOT EXISTS` /
`IF EXISTS`, so running one twice is harmless.

## New / empty database
Run the numbered files **in order**: `001_…` → `035_…`.
This order was checked on a fresh PostgreSQL 16 database: every file runs
once, top to bottom, without errors.

> The base tables `users`, `devices`, `policies`, `commands` and
> `device_policies` were created directly in Supabase at the start of the
> project and are not in any file here. For a brand-new database, export
> their definitions first (Supabase → Table Editor → table → "Definition")
> and run them before `001_…`.

## New migration
Add the next number, e.g. `033_add_something.sql`, write it with
`IF NOT EXISTS`, and note in the commit message that it must be run.

## `one-time/`
Data fixes that are **not** part of the schema. Run only when needed, once,
and read the comment at the top of each file first:

| File | What it does |
|---|---|
| `fix_duplicate_imei.sql` | Merges duplicate devices with the same IMEI and adds a protection index |
| `backfill_applications_from_apks.sql` | Adds an Applications row for APKs uploaded through the old Direct APK Install screen |
| `drop_unused_columns.sql` | Removes tables/columns the code no longer uses (only after the new backend is deployed) |
