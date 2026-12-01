# Appbox for Indigo

Monitor and control your [Appbox](https://www.appbox.co) account from [Indigo](https://www.indigodomo.com).

## Devices

**Appbox** (sensor; value = storage used %)
- Status, plan, app slots used/free, storage limit, domain count
- With live stats: storage used/free, growth over 24 hours and 7 days, projected days until full, 30-day upload/download, recent throughput, disk IO, low quota and throttled flags, abuse reports, migration progress

**Appbox App** (relay; on = running)
- Turn on/off to start/stop (frozen apps are unfrozen when turned on)
- Version, latest version, update available, boost slots, URL, domains and SSL
- With live stats: CPU %, memory %, disk read/write, network up/down, instant running/stopped changes, job status and last result, assigned ports

**Appbox Notifications** (needs live stats)
- Unread count and the latest notification from the dashboard's bell

## Actions

Restart, freeze and unfreeze an app; update an app to its latest version; run an app's custom actions; mark all notifications read; refresh now.

## Triggers

App stopped unexpectedly · app update available · app CPU or memory high for a set time · app job failed · Appbox status changed · storage above a threshold · storage projected full within N days · low quota or throttled · new abuse report · notification received (filter by type or text) · live stats sign-in failed

## Setup

1. In the Appbox dashboard go to **Account → API keys** and create a key with only the scopes you need:
   - Monitoring: `apps:read` (add `domains:read` for domains and URLs)
   - Start/stop/restart/freeze: `apps:lifecycle`
   - Update: `apps:version`
   - Custom actions: `custom_actions:read`, `custom_actions:execute`

   Avoid the "Full control" preset: it also allows installing and uninstalling apps and managing domains, which this plugin doesn't need.
2. Paste the key into the plugin config. **Plugins → Appbox → Test API Key** logs the scopes it actually has.
3. Optional: enable **Live stats** and enter your Appbox login.
4. Tick **Auto-create devices** to get a device for your Appbox, every installed app and notifications (new installs are picked up automatically), or use **Plugins → Appbox → Create Devices for All Apps Now**.
5. Optional: set **Device names** templates, e.g. `Appbox - {appname}`. Placeholders: `{boxname}`, `{boxid}`, `{plan}`, and for apps also `{appname}`, `{appid}`, `{version}`. **Plugins → Appbox → Rename Devices to Match Names** applies them to existing devices.

## About live stats

Storage used, bandwidth, per-app resource usage, notifications and abuse reports aren't in Appbox's Developer API. Live stats get them the way the Appbox dashboard does: by signing in with your account and listening on the dashboard's WebSockets. This is unofficial and could break if Appbox changes their dashboard; if it does, only those states stop updating and everything from the official API carries on.

Your session token is kept in the plugin prefs. Untick **Keep password** to discard the password after sign-in; you'll then need to re-enter it when the session expires (about 30 days). Accounts with two-factor authentication aren't supported yet.

Brief Appbox outages are retried quietly; a warning is only logged after 5 failed polls in a row, followed by a "recovered" line.

## Requirements

Indigo 2022.1 or later. `requests` and `websocket-client` are installed automatically from `requirements.txt`.

## Licence

MIT. Not affiliated with Appbox.
