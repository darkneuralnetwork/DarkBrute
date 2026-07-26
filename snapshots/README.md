# Snapshots

Exported device configuration files used by the **config inspection** mode
(the primary, no-login path). These are read locally and analyzed statically.

Add one snapshot per asset and reference it from `config/assets.yaml` under
the asset's `management.snapshot_file`.

## How to obtain snapshots (authorized, from your own devices)
- **MikroTik:** `/export` via WinBox/SSH, or `/system backup` -> save `.rsc`.
- **Huawei:** `display configuration` / `save backup-configuration`.
- **Hikvision:** Device web UI -> Configuration -> Export, or ISAPI
  `/ISAPI/System/configurationData` (authorized).
- **Dahua:** Web UI -> Setting -> System -> Info -> Export Config.

Keep snapshots in a secrets-controlled location; they may contain hashes.
