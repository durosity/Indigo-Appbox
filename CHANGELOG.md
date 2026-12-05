# Changelog

## 1.00.0

Renumbered for the Indigo Plugin Store, which allows at most 8 characters in a version. Replaces v2026.12.01.001.

- Fixed: an Appbox Notifications device created after the plugin had already seen your notifications stayed blank until a new one arrived. It now shows the latest notification straight away (without firing triggers).

## v2026.12.01.001

First public release.

- Official Developer API: Appbox and app devices, start/stop/restart/freeze/unfreeze, update to latest, custom actions
- Optional live stats via the dashboard's WebSockets: storage used and trend, days until full, 30-day bandwidth, per-app CPU/memory/disk/network, instant running/stopped, job progress, ports, migration progress
- Abuse report monitoring and the Appbox Notifications device
- Auto-create devices, with name templates and a rename tool
- Quiet handling of Appbox outages: one retry per request, a warning only after 5 failed polls in a row, then a "recovered" line
- Triggers for stopped apps, updates, high CPU/memory, failed jobs, storage thresholds, days until full, low quota/throttling, abuse reports, notifications and sign-in failures

Earlier private builds were numbered 1.0.0 to 1.3.1.
