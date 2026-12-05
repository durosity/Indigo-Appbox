#! /usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Appbox plugin for Indigo.

Two data sources:
  * Official Developer API (appbox_api.py) - polled. Box status, slots, plan,
    installed apps, start/stop/restart/freeze/update, custom actions.
  * Live stats (appbox_live.py) - optional, unofficial. The dashboard's own
    WebSocket pushes storage used every ~10 s and 30-day bandwidth every ~20 s.

MIT License - durosity
"""

import hashlib
import string
import json
import threading
import time
from datetime import datetime

import indigo

from appbox_api import AppboxAPI, AppboxAPIError
from appbox_live import (ABUSE_CLOSED, ABUSE_STATUS_LABELS, AppboxSession,
                         AuthError, LiveStatsClient, TwoFactorRequired,
                         summarise_container, summarise_quota, summarise_stats,
                         summarise_storage_trend, websocket)

APP_STOP_GRACE = 180          # s after a plugin-issued stop/restart/freeze where "stopped" is expected
LIST_CACHE_SECS = 60          # cache for ConfigUI menus
LIVE_STALE_SECS = 90          # quota.update normally arrives every ~10 s
RANGE_REFRESH_SECS = 600      # re-ask for 30d totals (another viewer may have changed the range)
LOGIN_RETRY_SECS = 1800       # don't hammer the login endpoint after a failure
BYTES_PER_GB = 1_000_000_000  # dashboard uses decimal GB
CONTAINER_REFRESH_SECS = 60   # container stats only arrive when asked for
ABUSE_POLL_SECS = 600
PORTS_POLL_SECS = 1800
NOTIFICATION_FETCH = 10
RUNNING_STATES = {"online": True, "offline": False, "inactive": False}

DEFAULT_BOX_TEMPLATE = "Appbox {boxname}"
DEFAULT_APP_TEMPLATE = "Appbox {appname}"
DEFAULT_NOTICES_NAME = "Appbox Notifications"
BOX_PLACEHOLDERS = {"boxname", "boxid", "plan"}
APP_PLACEHOLDERS = BOX_PLACEHOLDERS | {"appname", "appid", "version"}


class _Blank(dict):
    def __missing__(self, key):
        return ""


def _now_str():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Plugin(indigo.PluginBase):

    def __init__(self, pluginId, pluginDisplayName, pluginVersion, pluginPrefs, **kwargs):
        super().__init__(pluginId, pluginDisplayName, pluginVersion, pluginPrefs, **kwargs)
        self.debug = bool(pluginPrefs.get("showDebugInfo", False))

        self.api = None
        self.session = AppboxSession(self.logger, token=pluginPrefs.get("sessionToken") or None)

        self.triggers = {}
        self.live_clients = {}           # server_name -> LiveStatsClient
        self.cylo_for_box = {}           # Indigo box device id -> cylo id (dashboard id)
        self.recent_commands = {}        # app instance id -> time of plugin stop/restart/freeze
        self.list_cache = {}             # name -> (time, items)
        self.last_error_log = {}         # key -> time (log flood prevention)
        self.fail_counts = {}            # key -> consecutive transient failures

        self.next_poll = 0
        self.next_session_poll = 0
        self.next_range_request = 0
        self.next_login_allowed = 0
        self.two_factor_blocked = False
        self.lock = threading.RLock()

        self.instance_server = {}        # app instance id -> server name
        self.next_container_request = 0
        self.next_abuse_poll = 0
        self.next_ports_poll = 0
        self.domains_disabled = False    # key lacks domains:read
        self.resource_since = {}         # (trigger id, dev id) -> time threshold first exceeded
        self.resource_fired = set()      # (trigger id, dev id) already fired this excursion
        self.notif_last_id = int(pluginPrefs.get("notifLastId", 0) or 0)
        self.abuse_seen_max = int(pluginPrefs.get("abuseSeenMaxId", -1) or -1)

    # ================================================================ lifecycle

    def startup(self):
        self._build_api()
        if websocket is None:
            self.logger.warning("websocket-client isn't installed, so live stats are unavailable. "
                                "Indigo should install it from requirements.txt on reload.")
        self.logger.info("Appbox plugin started")

    def shutdown(self):
        self._stop_live_clients()

    def runConcurrentThread(self):
        try:
            while True:
                now = time.time()
                interval = self._poll_interval()

                if now >= self.next_poll:
                    self.next_poll = now + interval
                    self._poll_official()

                if now >= self.next_session_poll:
                    self.next_session_poll = now + interval
                    self._poll_session()

                self._watch_live(now)
                self.sleep(2)
        except self.StopThread:
            pass

    def deviceStartComm(self, dev):
        # Picks up state/UiDisplayStateId changes from Devices.xml on existing devices.
        dev.stateListOrDisplayStateIdChanged()
        self.next_poll = 0
        self.next_session_poll = 0

    def deviceStopComm(self, dev):
        self.cylo_for_box.pop(dev.id, None)
        for key in [k for k in self.resource_since if k[1] == dev.id]:
            self.resource_since.pop(key, None)
        self.resource_fired = {k for k in self.resource_fired if k[1] != dev.id}

    def triggerStartProcessing(self, trigger):
        self.triggers[trigger.id] = trigger

    def triggerStopProcessing(self, trigger):
        self.triggers.pop(trigger.id, None)

    # =========================================================== plugin config

    def validatePrefsConfigUi(self, valuesDict):
        errors = indigo.Dict()
        try:
            if int(valuesDict.get("pollInterval", 120)) < 30:
                raise ValueError
        except ValueError:
            errors["pollInterval"] = "Enter a whole number of seconds, 30 or more."

        for field, allowed in (("boxNameTemplate", BOX_PLACEHOLDERS),
                               ("appNameTemplate", APP_PLACEHOLDERS)):
            problem = self._check_template(valuesDict.get(field, ""), allowed)
            if problem:
                errors[field] = problem

        if not valuesDict.get("apiKey", "").strip():
            errors["apiKey"] = "An Appbox API key is required."

        if valuesDict.get("liveStatsEnabled"):
            if not valuesDict.get("email", "").strip():
                errors["email"] = "Your Appbox login email is needed for live stats."
            if not valuesDict.get("password") and not self.pluginPrefs.get("sessionToken"):
                errors["password"] = "Your Appbox password is needed to sign in the first time."

        if errors:
            return False, valuesDict, errors
        return True, valuesDict

    def closedPrefsConfigUi(self, valuesDict, userCancelled):
        if userCancelled:
            return
        self.debug = bool(valuesDict.get("showDebugInfo", False))

        # New credentials: drop the old session so we sign in fresh.
        fp = self._login_fingerprint(valuesDict.get("email", ""), valuesDict.get("password", ""))
        if valuesDict.get("password") and fp != self.pluginPrefs.get("loginFingerprint"):
            self._set_session_token(None)
        elif valuesDict.get("email", "").strip().lower() != self.pluginPrefs.get("loginEmail", ""):
            self._set_session_token(None)
        self.two_factor_blocked = False
        self.next_login_allowed = 0

        self._build_api()
        self.domains_disabled = False
        self.list_cache.clear()
        self.next_poll = 0
        self.next_session_poll = 0

    @staticmethod
    def _login_fingerprint(email, password):
        return hashlib.sha256(f"{email.strip().lower()}\n{password}".encode()).hexdigest()

    def _build_api(self):
        key = self.pluginPrefs.get("apiKey", "").strip()
        self.api = AppboxAPI(key, self.logger) if key else None

    def _poll_interval(self):
        try:
            return max(30, int(self.pluginPrefs.get("pollInterval", 120)))
        except (TypeError, ValueError):
            return 120

    # ================================================================ helpers

    def _log_error_once(self, key, message, every=900, level="error"):
        """Log a repeating problem at most once per `every` seconds."""
        now = time.time()
        if now - self.last_error_log.get(key, 0) >= every:
            self.last_error_log[key] = now
            getattr(self.logger, level)(message)
        else:
            self.logger.debug(message)

    def _transient_failure(self, key, message, threshold=5):
        """A network blip: debug-log it, and only warn once it keeps happening."""
        count = self.fail_counts.get(key, 0) + 1
        self.fail_counts[key] = count
        if count < threshold:
            self.logger.debug(f"{message} (attempt {count}; will retry next poll)")
        else:
            self._log_error_once(key, f"{message} ({count} times in a row; still retrying)",
                                 level="warning")

    def _clear_error(self, key):
        self.fail_counts.pop(key, None)
        if self.last_error_log.pop(key, None):
            self.logger.info(f"Appbox: {key} recovered")

    @staticmethod
    def _same(old, new):
        if isinstance(new, float) or isinstance(old, float):
            try:
                return round(float(old), 2) == round(float(new), 2)
            except (TypeError, ValueError):
                return False
        return old == new

    def _update(self, dev, values, sensor=None):
        """Push only changed states. sensor = (value, uiValue) for box devices."""
        changes = []
        for key, val in values.items():
            if val is None or key not in dev.states:
                continue
            if not self._same(dev.states.get(key), val):
                changes.append({"key": key, "value": val})
        if sensor is not None:
            value, ui = sensor
            if not self._same(dev.states.get("sensorValue"), value):
                changes.append({"key": "sensorValue", "value": value,
                                "uiValue": ui, "decimalPlaces": 1})
        if changes:
            dev.updateStatesOnServer(changes)

    def _devices(self, type_id):
        return [d for d in indigo.devices.iter(f"self.{type_id}") if d.enabled and d.configured]

    def _fire(self, event_id, dev_id, check=None):
        for trig in list(self.triggers.values()):
            if trig.pluginTypeId != event_id:
                continue
            target = str(trig.pluginProps.get("deviceId", "any") or "any")
            if target != "any" and target != str(dev_id):
                continue
            if check is not None and not check(trig):
                continue
            indigo.trigger.execute(trig)

    def _cached(self, name, loader):
        hit = self.list_cache.get(name)
        if hit and time.time() - hit[0] < LIST_CACHE_SECS:
            return hit[1]
        items = loader()
        self.list_cache[name] = (time.time(), items)
        return items

    # ============================================================ official API

    def _poll_official(self):
        if self.api is None:
            for dev in self._devices("appboxBox") + self._devices("appboxApp"):
                self._update(dev, {"apiStatus": "no API key"})
            return
        try:
            boxes = self.api.list_appboxes()
            apps = self.api.list_apps()
        except AppboxAPIError as exc:
            self._handle_api_error("poll", exc)
            if self.fail_counts.get("poll", 5) >= 5:
                for dev in self._devices("appboxBox") + self._devices("appboxApp"):
                    self._update(dev, {"apiStatus": f"error: {exc}"[:100]})
            return
        self._clear_error("poll")

        boxes_by_id = {b.get("id"): b for b in boxes}
        apps_by_id = {a.get("id"): a for a in apps}
        self.list_cache["boxes"] = (time.time(), boxes)
        self.list_cache["apps"] = (time.time(), apps)

        if self.pluginPrefs.get("autoCreateDevices", False):
            self._create_missing_devices(boxes, apps)

        for dev in self._devices("appboxBox"):
            box = boxes_by_id.get(self._int_prop(dev, "boxId"))
            if box is None:
                self._update(dev, {"apiStatus": "not found"})
                continue
            self._apply_box(dev, box)

        for dev in self._devices("appboxApp"):
            app = apps_by_id.get(self._int_prop(dev, "appId"))
            if app is None:
                self._update(dev, {"apiStatus": "not found (uninstalled?)"})
                continue
            self._apply_app(dev, app)

        self._poll_domains()

    def _poll_domains(self):
        if self.domains_disabled:
            return
        try:
            domains = self.api.list_domains()
        except AppboxAPIError as exc:
            if exc.err_type == "missing_scope" or exc.status == 403:
                self.domains_disabled = True
                self.logger.info("API key has no domains:read scope, so domain states are skipped. "
                                 "Add the scope and reload the plugin config to enable them.")
            else:
                self._log_error_once("domains", f"Appbox domains lookup failed: {exc}",
                                     level="warning")
            return
        self._clear_error("domains")
        by_app = {}
        for d in domains:
            if d.get("app_instance_id"):
                by_app.setdefault(int(d["app_instance_id"]), []).append(d)
        for dev in self._devices("appboxApp"):
            mine = sorted(by_app.get(self._int_prop(dev, "appId"), []),
                          key=lambda d: d.get("domain") or "")
            self._update(dev, {
                "domains": ", ".join(d.get("domain") or "" for d in mine),
                "domainsSSL": bool(mine) and all(bool(d.get("has_ssl")) for d in mine),
            })
        for dev in self._devices("appboxBox"):
            self._update(dev, {"domainCount": len(domains)})

    # ------------------------------------------------------ device creation

    def _device_folder_id(self):
        name = (self.pluginPrefs.get("deviceFolder") or "").strip()
        if not name:
            return 0
        if name in indigo.devices.folders:
            return indigo.devices.folders[name].id
        try:
            folder = indigo.devices.folder.create(name)
            self.logger.info(f"Created device folder '{name}'")
            return folder.id
        except Exception as exc:
            self._log_error_once("folder", f"Couldn't create device folder '{name}': {exc}")
            return 0

    @staticmethod
    def _unique_name(base, exclude_id=None):
        name, n = base, 2
        while name in indigo.devices and indigo.devices[name].id != exclude_id:
            name = f"{base} {n}"
            n += 1
        return name

    @staticmethod
    def _check_template(template, allowed):
        """Return an error message, or '' if the template is usable."""
        if not template.strip():
            return ""   # blank = use the default
        try:
            fields = {f for _, f, _, _ in string.Formatter().parse(template) if f is not None}
        except ValueError:
            return "Unbalanced { } braces."
        bad = sorted(f for f in fields if f.lower() not in allowed)
        if bad:
            return (f"Unknown placeholder {{{bad[0]}}}. Use: "
                    + ", ".join("{" + a + "}" for a in sorted(allowed)))
        return ""

    def _render_name(self, pref, default, values):
        template = (self.pluginPrefs.get(pref) or "").strip() or default
        # Placeholders are case-insensitive: {AppName} works as well as {appname}.
        lowered = "".join(
            lit + ("{" + f.lower() + "}" if f is not None else "")
            for lit, f, _, _ in string.Formatter().parse(template))
        try:
            name = lowered.format_map(_Blank(values))
        except (ValueError, IndexError):
            name = default.format_map(_Blank(values))
        name = " ".join(name.split())          # collapse doubled spaces from blank fields
        return name.rstrip(" -–•|:").strip() or default.format_map(_Blank(values))

    @staticmethod
    def _box_values(box):
        return {"boxname": box.get("name") or str(box.get("id")),
                "boxid": str(box.get("id") or ""),
                "plan": (box.get("plan") or {}).get("name") or ""}

    def _app_values(self, app, boxes_by_id):
        box = boxes_by_id.get(app.get("appbox_id")) or {"id": app.get("appbox_id")}
        values = self._box_values(box)
        values.update({"appname": (app.get("app") or {}).get("name") or f"App {app.get('id')}",
                       "appid": str(app.get("id") or ""),
                       "version": app.get("version") or ""})
        return values

    def _create_missing_devices(self, boxes, apps):
        """Create a device for every Appbox and installed app that doesn't have one.

        Matches on the boxId/appId prop, so renamed or moved devices are left
        alone. Nothing is ever deleted: uninstalled apps keep their device and
        show apiStatus 'not found'.
        """
        have_boxes = {self._int_prop(d, "boxId") for d in indigo.devices.iter("self.appboxBox")}
        have_apps = {self._int_prop(d, "appId") for d in indigo.devices.iter("self.appboxApp")}
        boxes_by_id = {b.get("id"): b for b in boxes}

        new_boxes = [b for b in boxes if b.get("id") and b["id"] not in have_boxes]
        new_apps = [a for a in apps if a.get("id") and a["id"] not in have_apps
                    and a.get("status") not in ("installing", "uninstalling")]
        want_notices = (self._live_enabled()
                        and not any(True for _ in indigo.devices.iter("self.appboxNotifications")))
        if not new_boxes and not new_apps and not want_notices:
            return 0

        folder_id = self._device_folder_id()
        created = 0

        for box in new_boxes:
            props = {"boxId": str(box["id"]), "address": str(box["id"]),
                     "SupportsSensorValue": True, "SupportsOnState": False,
                     "SupportsStatusRequest": True}
            name = self._unique_name(self._render_name("boxNameTemplate", DEFAULT_BOX_TEMPLATE,
                                                       self._box_values(box)))
            try:
                indigo.device.create(protocol=indigo.kProtocol.Plugin, address=str(box["id"]),
                                     name=name, deviceTypeId="appboxBox", props=props,
                                     folder=folder_id)
                self.logger.info(f"Created device '{name}'")
                created += 1
            except Exception as exc:
                self.logger.error(f"Couldn't create device for Appbox {box['id']}: {exc}")

        for app in new_apps:
            name = self._unique_name(self._render_name("appNameTemplate", DEFAULT_APP_TEMPLATE,
                                                       self._app_values(app, boxes_by_id)))
            props = {"appId": str(app["id"]), "address": str(app["id"]),
                     "SupportsStatusRequest": True}
            try:
                indigo.device.create(protocol=indigo.kProtocol.Plugin, address=str(app["id"]),
                                     name=name, deviceTypeId="appboxApp", props=props,
                                     folder=folder_id)
                self.logger.info(f"Created device '{name}'")
                created += 1
            except Exception as exc:
                self.logger.error(f"Couldn't create device for app {app['id']}: {exc}")

        if want_notices:
            name = self._unique_name((self.pluginPrefs.get("noticesName") or "").strip()
                                     or DEFAULT_NOTICES_NAME)
            try:
                indigo.device.create(protocol=indigo.kProtocol.Plugin, address="",
                                     name=name, deviceTypeId="appboxNotifications",
                                     props={}, folder=folder_id)
                self.logger.info(f"Created device '{name}'")
                created += 1
            except Exception as exc:
                self.logger.error(f"Couldn't create notifications device: {exc}")

        if created:
            self.next_poll = time.time() + 5        # fill in the new devices' states
            self.next_session_poll = time.time() + 5
        return created

    def _handle_api_error(self, key, exc):
        if exc.err_type == "missing_scope":
            self._log_error_once(key, f"Appbox API key is missing scopes: "
                                      f"{', '.join(exc.missing_scopes) or exc}")
        elif exc.status == 401:
            self._log_error_once(key, "Appbox rejected the API key (expired or revoked?). "
                                      "Check it in the plugin config.")
        elif exc.status is None or exc.status >= 500:
            # Network blip or Appbox having a moment: retried next poll anyway.
            self._transient_failure(key, f"Appbox API: {exc}")
        elif exc.status == 429:
            self._log_error_once(key, "Appbox API rate limit hit; will retry next poll.",
                                 level="warning")
        else:
            self._log_error_once(key, f"Appbox API error: {exc}")

    @staticmethod
    def _int_prop(dev, key):
        try:
            return int(dev.pluginProps.get(key, 0))
        except (TypeError, ValueError):
            return 0

    def _apply_box(self, dev, box):
        old_status = dev.states.get("status", "")
        plan = box.get("plan") or {}
        values = {
            "boxId": int(box.get("id") or 0),
            "boxName": box.get("name") or "",
            "status": box.get("status") or "",
            "enabled": bool(box.get("enabled")),
            "planName": plan.get("name") or "",
            "appSlots": int(box.get("app_slots") or 0),
            "usedSlots": int(box.get("used_slots") or 0),
            "freeSlots": int(box.get("free_slots") or 0),
            "resourceMultiplier": float(box.get("resource_multiplier") or 0),
            "domain": box.get("domain") or "",
            "apiStatus": "ok",
            "lastUpdate": _now_str(),
        }
        limit = box.get("storage_limit_gb")
        if isinstance(limit, (int, float)):
            values["storageLimitGB"] = float(limit)
        self._update(dev, values)

        new_status = values["status"]
        if old_status and new_status and old_status != new_status:
            self.logger.info(f"{dev.name}: status changed from {old_status} to {new_status}")
            self._fire("boxStatusChanged", dev.id)

    def _apply_app(self, dev, app):
        app_id = int(app.get("id") or 0)
        was_running = bool(dev.states.get("running", False))
        had_update = bool(dev.states.get("updateAvailable", False))
        first_poll = not dev.states.get("lastUpdate")

        boost = app.get("boost") or {}
        info = app.get("app") or {}
        status = app.get("status") or ""
        running = bool(app.get("running"))
        update_available = bool(app.get("update_available"))

        self._update(dev, {
            "appInstanceId": app_id,
            "appName": info.get("name") or "",
            "appboxId": int(app.get("appbox_id") or 0),
            "status": status,
            "running": running,
            "frozen": bool(app.get("frozen")),
            "version": app.get("version") or "",
            "latestVersion": app.get("latest_version") or "",
            "updateAvailable": update_available,
            "appSlots": int(app.get("app_slots") or 0),
            "boostSlots": int(boost.get("slots") or 0),
            "boostMaxSlots": int(boost.get("max_slots") or 0),
            "url": app.get("url") or "",
            "apiStatus": "ok",
            "lastUpdate": _now_str(),
        })
        if dev.onState != running:
            dev.updateStateOnServer("onOffState", running)

        if first_poll:
            return
        self._running_changed(dev, app_id, was_running, running, status)
        if update_available and not had_update:
            self.logger.info(f"{dev.name}: update available "
                             f"({app.get('version')} → {app.get('latest_version')})")
            self._fire("appUpdateAvailable", dev.id)

    def _running_changed(self, dev, app_id, was_running, running, status):
        if not (was_running and not running):
            return
        expected = (time.time() - self.recent_commands.get(app_id, 0) < APP_STOP_GRACE
                    or status in ("updating", "installing", "uninstalling", "deleting", "frozen"))
        if expected:
            self.logger.debug(f"{dev.name}: stopped (expected, status {status})")
        else:
            self.logger.warning(f"{dev.name}: app stopped unexpectedly (status {status})")
            self._fire("appStoppedUnexpectedly", dev.id)

    # ============================================================== live stats

    def _live_enabled(self):
        return bool(self.pluginPrefs.get("liveStatsEnabled", False))

    def _set_session_token(self, token):
        self.session.token = token
        self.pluginPrefs["sessionToken"] = token or ""
        self.savePluginPrefs()

    def _set_live_status(self, status, devs=None):
        for dev in devs if devs is not None else self._devices("appboxBox"):
            self._update(dev, {"liveStats": status})

    def _ensure_logged_in(self):
        """Return True when we have a session token (logging in if allowed)."""
        if self.session.token:
            return True
        if self.two_factor_blocked or time.time() < self.next_login_allowed:
            return False
        email = self.pluginPrefs.get("email", "").strip()
        password = self.pluginPrefs.get("password", "")
        if not email or not password:
            self._log_error_once("live-login", "Live stats need signing in: enter your Appbox "
                                               "password in the plugin config.", level="warning")
            self._set_live_status("login required")
            return False
        try:
            token = self.session.login(email, password)
        except TwoFactorRequired:
            self.two_factor_blocked = True
            self.logger.error("Your Appbox account has 2FA turned on, which live stats don't "
                              "support yet. Official API monitoring carries on.")
            self._set_live_status("2FA not supported")
            self._fire("liveStatsAuthFailed", 0)
            return False
        except AuthError as exc:
            self.next_login_allowed = time.time() + LOGIN_RETRY_SECS
            self._log_error_once("live-login", f"Appbox live stats sign-in failed: {exc}")
            self._set_live_status("login failed")
            self._fire("liveStatsAuthFailed", 0)
            return False
        except ConnectionError as exc:
            self._transient_failure("live-login", f"Appbox live stats sign-in failed: {exc}")
            return False

        self._set_session_token(token)
        self.pluginPrefs["loginFingerprint"] = self._login_fingerprint(email, password)
        self.pluginPrefs["loginEmail"] = email.lower()
        self.savePluginPrefs()
        if not self.pluginPrefs.get("storePassword", True):
            self.pluginPrefs["password"] = ""
            self.savePluginPrefs()
        self._clear_error("live-login")
        self.logger.info("Signed in to Appbox for live stats")
        return True

    def _poll_session(self):
        """REST side of live stats: flags (low quota/throttled) and server names."""
        box_devs = self._devices("appboxBox")
        if not self._live_enabled():
            if self.live_clients:
                self._stop_live_clients()
            self._set_live_status("disabled", box_devs)
            return
        if websocket is None or not (box_devs or self._devices("appboxApp")
                                     or self._devices("appboxNotifications")):
            return
        if not self._ensure_logged_in():
            self._stop_live_clients()
            return

        try:
            cylos = self.session.list_cylos()
        except AuthError:
            # Token expired/invalidated: forget it and try one fresh login.
            self.logger.info("Appbox session expired; signing in again")
            self._set_session_token(None)
            self._stop_live_clients()
            if not self._ensure_logged_in():
                return
            try:
                cylos = self.session.list_cylos()
            except (AuthError, ConnectionError) as exc:
                self._log_error_once("live-rest", f"Appbox live stats sign-in check failed: {exc}")
                return
        except ConnectionError as exc:
            # Live WebSocket streams carry on; only the flags/server refresh is skipped.
            self._transient_failure("live-rest", f"Couldn't refresh Appbox quota/throttle "
                                                 f"flags: {exc}")
            return
        self._clear_error("live-rest")

        by_id = {c.get("id"): c for c in cylos}
        by_name = {c.get("cyloname"): c for c in cylos}
        wanted = {}  # server_name -> set(cylo ids)

        for dev in box_devs:
            box_id = self._int_prop(dev, "boxId")
            # Developer API id and dashboard ("cylo") id are expected to match;
            # fall back to name if they ever don't.
            cylo = by_id.get(box_id) or by_name.get(dev.states.get("boxName"))
            if cylo is None:
                self._update(dev, {"liveStats": "box not found"})
                continue
            if cylo.get("id") != box_id:
                self.logger.debug(f"{dev.name}: matched dashboard box {cylo.get('id')} by name")
            self.cylo_for_box[dev.id] = cylo.get("id")

            old_low = bool(dev.states.get("lowQuota", False))
            old_thr = bool(dev.states.get("throttled", False))
            low = bool(cylo.get("low_quota"))
            thr = bool(cylo.get("is_throttled"))
            self._update(dev, {"lowQuota": low, "throttled": thr})
            if low and not old_low:
                self.logger.warning(f"{dev.name}: Appbox flagged low quota")
                self._fire("boxAlert", dev.id,
                           lambda t: t.pluginProps.get("alertType", "any") in ("any", "lowQuota"))
            if thr and not old_thr:
                self.logger.warning(f"{dev.name}: Appbox is throttled")
                self._fire("boxAlert", dev.id,
                           lambda t: t.pluginProps.get("alertType", "any") in ("any", "throttled"))

            server = cylo.get("server_name")
            if server:
                wanted.setdefault(server, (set(), set()))[0].add(cylo.get("id"))

        self._map_instances(wanted)
        if wanted:
            # The account-wide socket gets the same channels the dashboard gives it.
            cyl = set().union(*(w[0] for w in wanted.values()))
            ins = set().union(*(w[1] for w in wanted.values()))
            wanted[LiveStatsClient.CENTRAL] = (cyl, ins)
        self._sync_live_clients(wanted)

        now = time.time()
        self._poll_notifications()
        if now >= self.next_abuse_poll:
            self.next_abuse_poll = now + ABUSE_POLL_SECS
            self._poll_abuse()
        if now >= self.next_ports_poll:
            self.next_ports_poll = now + PORTS_POLL_SECS
            self._poll_ports()

    def _session_call(self, key, fn, *args):
        """Run a dashboard REST call; logs quietly and returns None on failure."""
        try:
            result = fn(*args)
        except AuthError:
            self.next_session_poll = 0      # main path re-logs in next loop
            self._set_session_token(None)
            return None
        except ConnectionError as exc:
            self._transient_failure(key, f"Appbox {key} lookup failed: {exc}")
            return None
        self._clear_error(key)
        return result

    def _map_instances(self, wanted):
        app_devs = self._devices("appboxApp")
        if not app_devs:
            return
        instances = self._session_call("apps", self.session.list_instances)
        if instances is None:
            return
        self.instance_server = {i.get("id"): i.get("server_name") for i in instances
                                if i.get("id") and i.get("server_name")}
        for dev in app_devs:
            iid = self._int_prop(dev, "appId")
            server = self.instance_server.get(iid)
            if server is None:
                self._log_error_once(f"instance-{iid}", f"{dev.name}: app {iid} not found in the "
                                     f"dashboard's app list, so it gets no live stats",
                                     every=86400, level="warning")
                continue
            wanted.setdefault(server, (set(), set()))[1].add(iid)

    def _poll_notifications(self):
        devs = self._devices("appboxNotifications")
        body = self._session_call("notifications", self.session.list_notifications,
                                  NOTIFICATION_FETCH)
        if body is None:
            return
        items = sorted(body.get("items") or [], key=lambda n: n.get("id") or 0)
        for dev in devs:
            self._update(dev, {"unreadCount": int(body.get("unread") or 0)})
        for item in items:
            self._apply_notification(item)
        # A device created after notifications were first seen would otherwise stay
        # blank until the next new one arrives: fill it with the latest, no trigger.
        if items:
            latest = items[-1]
            for dev in devs:
                if not dev.states.get("lastId"):
                    self._update(dev, self._notification_values(latest))

    @staticmethod
    def _notification_values(n):
        return {
            "lastId": int(n.get("id") or 0),
            "lastMessage": n.get("content") or "",
            "lastType": n.get("type") or "",
            "lastAction": n.get("action") or "",
            "lastTime": (n.get("created_at") or "").replace("T", " ")[:19],
        }

    def _apply_notification(self, n, unread_count=None):
        nid = int(n.get("id") or 0)
        if not nid:
            return
        first_run = self.notif_last_id == 0
        if nid <= self.notif_last_id:
            return
        self.notif_last_id = nid
        self.pluginPrefs["notifLastId"] = nid
        values = {
            "lastId": nid,
            "lastMessage": n.get("content") or "",
            "lastType": n.get("type") or "",
            "lastAction": n.get("action") or "",
            "lastTime": (n.get("created_at") or "").replace("T", " ")[:19],
        }
        if unread_count is not None:
            values["unreadCount"] = int(unread_count)
        for dev in self._devices("appboxNotifications"):
            self._update(dev, values)
        if first_run:
            return      # don't replay history the first time
        self.logger.info(f"Appbox: {values['lastMessage']}")

        def matches(trig):
            want_type = trig.pluginProps.get("typeFilter", "any")
            text = (trig.pluginProps.get("textContains") or "").strip().lower()
            if want_type != "any" and want_type != values["lastType"]:
                return False
            return not text or text in values["lastMessage"].lower()
        self._fire("notificationReceived", 0, matches)

    def _poll_abuse(self):
        box_devs = self._devices("appboxBox")
        if not box_devs:
            return
        reports = self._session_call("abuse", self.session.list_abuse)
        if reports is None:
            return
        first_run = self.abuse_seen_max < 0
        newest_seen = max([int(r.get("id") or 0) for r in reports] + [max(self.abuse_seen_max, 0)])
        for dev in box_devs:
            cid = self.cylo_for_box.get(dev.id)
            mine = sorted([r for r in reports if r.get("cylo_id") == cid],
                          key=lambda r: r.get("id") or 0)
            open_ = [r for r in mine if r.get("status") not in ABUSE_CLOSED]
            latest = mine[-1] if mine else {}
            self._update(dev, {
                "abuseOpen": len(open_),
                "abuseTotal": len(mine),
                "abuseLatestSubject": latest.get("subject") or "",
                "abuseLatestStatus": ABUSE_STATUS_LABELS.get(latest.get("status"),
                                                             str(latest.get("status", ""))),
                "abuseLatestDate": (latest.get("created_at") or "").replace("T", " ")[:19],
            })
            if first_run:
                continue
            for r in mine:
                if int(r.get("id") or 0) > self.abuse_seen_max:
                    self.logger.warning(f"{dev.name}: new abuse report: {r.get('subject')}")
                    self._fire("abuseReportNew", dev.id)
        self.abuse_seen_max = newest_seen
        self.pluginPrefs["abuseSeenMaxId"] = newest_seen

    def _poll_ports(self):
        for dev in self._devices("appboxApp"):
            iid = self._int_prop(dev, "appId")
            server = self.instance_server.get(iid)
            if not server:
                continue
            ports = self._session_call("ports", self.session.get_ports, server, iid)
            if ports is None:
                continue
            parts = []
            for p in sorted(ports, key=lambda p: p.get("host_port") or 0):
                host, inner = p.get("host_port"), p.get("internal_port")
                proto = p.get("protocol") or "tcp"
                parts.append(f"{host}/{proto}" if host == inner else f"{host}→{inner}/{proto}")
            self._update(dev, {"ports": ", ".join(parts)})

    def _sync_live_clients(self, wanted):
        """wanted: server name -> (cylo ids, instance ids)."""
        with self.lock:
            for server, client in list(self.live_clients.items()):
                w = wanted.get(server)
                if (w is None or set(client.cylo_ids) != w[0]
                        or set(client.instance_ids) != w[1]
                        or client.token != self.session.token):
                    client.stop()
                    del self.live_clients[server]
            for server, (cylos, instances) in wanted.items():
                if server not in self.live_clients:
                    client = LiveStatsClient(server, cylos, self.session.token,
                                             self._on_live_event, self._on_live_status,
                                             self.logger, instance_ids=instances)
                    self.live_clients[server] = client
                    client.start()

    def _stop_live_clients(self):
        with self.lock:
            for client in self.live_clients.values():
                client.stop()
            self.live_clients.clear()

    def _watch_live(self, now):
        with self.lock:
            clients = list(self.live_clients.values())
        for client in clients:
            if client.server_name == LiveStatsClient.CENTRAL:
                continue    # the account socket is legitimately quiet for long periods
            if client.connected and now - client.last_message > LIVE_STALE_SECS:
                self.logger.debug(f"Live stats from {client.server_name} went quiet; reconnecting")
                client.kick()
            if client.empty_sessions >= 3:
                # Connects then closes without data: most likely the session is no
                # longer accepted. Re-check via REST, which re-logs in if needed.
                client.empty_sessions = 0
                self.next_session_poll = 0
        if clients and now >= self.next_range_request:
            self.next_range_request = now + RANGE_REFRESH_SECS
            for client in clients:
                client.request_range()
        if clients and now >= self.next_container_request:
            self.next_container_request = now + CONTAINER_REFRESH_SECS
            for client in clients:
                client.request_container_stats()

    def _box_devs_for_cylo(self, cylo_id):
        ids = [dev_id for dev_id, cid in self.cylo_for_box.items() if cid == cylo_id]
        return [indigo.devices[i] for i in ids if i in indigo.devices]

    def _on_live_status(self, server_name, status):
        if server_name == LiveStatsClient.CENTRAL:
            self.logger.debug(f"Appbox account socket {status}")
            return
        for dev in self._devices("appboxBox"):
            cid = self.cylo_for_box.get(dev.id)
            client = self.live_clients.get(server_name)
            if client and cid in client.cylo_ids:
                self._update(dev, {"liveStats": status})

    def _app_devs_for_instance(self, instance_id):
        try:
            iid = int(instance_id)
        except (TypeError, ValueError):
            return []
        return [d for d in self._devices("appboxApp") if self._int_prop(d, "appId") == iid]

    def _on_live_event(self, event, data):
        if event == "container_stats.update":
            c = summarise_container(data)
            for dev in self._app_devs_for_instance(data.get("instance_id")):
                self._apply_container(dev, c)
            return
        if event == "instance.state":
            for dev in self._app_devs_for_instance(data.get("instance_id")):
                self._apply_instance_state(dev, data.get("status") or "")
            return
        if event.startswith("job."):
            for dev in self._app_devs_for_instance(data.get("instance_id")):
                self._apply_job(dev, event, data)
            return
        if event == "notification.created":
            self._apply_notification(data, data.get("unread_count"))
            return
        if event == "notification.unread_count":
            for dev in self._devices("appboxNotifications"):
                self._update(dev, {"unreadCount": int(data.get("count") or 0)})
            return
        if event in ("app.boost.updated", "domain.changed"):
            self.next_poll = min(self.next_poll, time.time() + 5)
            return
        if event in ("cylo.quota.low", "cylo.quota.normal", "cylo.throttle.changed"):
            self.next_session_poll = 0      # refresh the flags straight away
            return
        if event == "user.session_expired":
            self.logger.info("Appbox ended the dashboard session; signing in again")
            self._set_session_token(None)
            self.next_session_poll = 0
            return

        cylo_id = data.get("cylo_id")
        try:
            cylo_id = int(cylo_id)
        except (TypeError, ValueError):
            return
        devs = self._box_devs_for_cylo(cylo_id)
        if event == "quota.update":
            q = summarise_quota(data)
            for dev in devs:
                self._apply_quota(dev, q)
        elif event == "stats.update":
            s = summarise_stats(data)
            trend = (summarise_storage_trend(data)
                     if data.get("range") == LiveStatsClient.STATS_RANGE else {})
            for dev in devs:
                self._apply_stats(dev, s)
                if trend:
                    self._apply_trend(dev, trend)
        elif event == "migration.progress":
            for dev in devs:
                self._update(dev, {
                    "migrationPercent": float(data.get("complete_percent") or 0),
                    "migrationPhase": str(data.get("phase", "")),
                    "migrationEta": str(data.get("ETA") or ""),
                })
        elif event == "migration.completed":
            for dev in devs:
                self._update(dev, {"migrationPercent": 100.0, "migrationEta": "complete"})
                self.logger.info(f"{dev.name}: migration complete")
            self.next_poll = 0

    def _apply_quota(self, dev, q):
        used = q.get("used_gb")
        if used is None:
            return
        limit = float(dev.states.get("storageLimitGB") or 0) or q.get("hard_gb") or 0
        pct = round(used / limit * 100, 1) if limit else 0.0
        old_pct = float(dev.states.get("storageUsedPct") or 0)

        self._update(dev, {
            "storageUsedGB": round(used, 2),
            "storageSoftGB": q.get("soft_gb"),
            "storageHardGB": q.get("hard_gb"),
            "storageFreeGB": round(max(0.0, limit - used), 2) if limit else None,
            "storageUsedPct": pct,
            "liveStats": "connected",
            "liveStatsUpdated": _now_str(),
        }, sensor=(pct, f"{pct:.1f}%"))

        def crossed(trig):
            try:
                thr = float(trig.pluginProps.get("threshold", 90))
            except (TypeError, ValueError):
                return False
            return old_pct < thr <= pct
        self._fire("storageThreshold", dev.id, crossed)

    def _apply_stats(self, dev, s):
        values = {
            "recentUploadMbps": round(s["recent_upload_mbps"], 2) if "recent_upload_mbps" in s else None,
            "recentDownloadMbps": round(s["recent_download_mbps"], 2) if "recent_download_mbps" in s else None,
            "diskIoUtil": s.get("disk_io_util"),
            "liveStatsUpdated": _now_str(),
        }
        # Totals cover whatever range the server last served; only trust 30d ones.
        if s.get("range") == LiveStatsClient.STATS_RANGE:
            if "upload_total_bytes" in s:
                values["upload30dGB"] = round(s["upload_total_bytes"] / BYTES_PER_GB, 2)
            if "download_total_bytes" in s:
                values["download30dGB"] = round(s["download_total_bytes"] / BYTES_PER_GB, 2)
        self._update(dev, values)

    def _apply_trend(self, dev, t):
        week = t.get("growth_week_bytes")
        day = t.get("growth_day_bytes")
        values = {}
        if day is not None:
            values["storageGrowthDayGB"] = round(day / BYTES_PER_GB, 2)
        if week is not None:
            values["storageGrowthWeekGB"] = round(week / BYTES_PER_GB, 2)
        limit = float(dev.states.get("storageLimitGB") or 0)
        old_days = float(dev.states.get("daysUntilFull") or -1)
        days = -1.0
        if week is not None and week > 0 and limit:
            free = limit * BYTES_PER_GB - t["used_bytes"]
            days = round(max(0.0, free / (week / 7)), 1)
            values["daysUntilFullText"] = (f"{days:.0f} days" if days < 3650
                                           else "over 10 years")
        elif week is not None:
            values["daysUntilFullText"] = "not filling"
        values["daysUntilFull"] = days
        self._update(dev, values)

        if days < 0:
            return

        def crossed(trig):
            try:
                thr = float(trig.pluginProps.get("days", 30))
            except (TypeError, ValueError):
                return False
            return (old_days < 0 or old_days > thr) and days <= thr
        self._fire("storageDaysUntilFull", dev.id, crossed)

    def _apply_container(self, dev, c):
        if not c.get("has_data"):
            # Stopped apps return empty histories.
            self._update(dev, {"cpuPct": 0.0, "memPct": 0.0, "diskReadMBs": 0.0,
                               "diskWriteMBs": 0.0, "netDownMbps": 0.0, "netUpMbps": 0.0})
            self._check_resource_triggers(dev, 0.0, 0.0)
            return
        self._update(dev, {
            "cpuPct": round(c.get("cpu_pct", 0.0), 1),
            "memPct": round(c.get("mem_pct", 0.0), 2),
            "diskReadMBs": round(c.get("disk_read_mbs", 0.0), 3),
            "diskWriteMBs": round(c.get("disk_write_mbs", 0.0), 3),
            "netDownMbps": round(c.get("net_down_mbps", 0.0), 3),
            "netUpMbps": round(c.get("net_up_mbps", 0.0), 3),
            "resourceStatsUpdated": _now_str(),
        })
        self._check_resource_triggers(dev, c.get("cpu_pct", 0.0), c.get("mem_pct", 0.0))

    def _check_resource_triggers(self, dev, cpu, mem):
        now = time.time()
        for trig in list(self.triggers.values()):
            if trig.pluginTypeId != "appResourceHigh":
                continue
            props = trig.pluginProps
            target = str(props.get("deviceId", "any") or "any")
            if target != "any" and target != str(dev.id):
                continue
            try:
                thr = float(props.get("threshold", 90))
                minutes = float(props.get("minutes", 5))
            except (TypeError, ValueError):
                continue
            value = cpu if props.get("metric", "cpu") == "cpu" else mem
            key = (trig.id, dev.id)
            if value >= thr:
                since = self.resource_since.setdefault(key, now)
                if now - since >= minutes * 60 and key not in self.resource_fired:
                    self.resource_fired.add(key)
                    self.logger.warning(f"{dev.name}: {props.get('metric', 'cpu').upper()} at "
                                        f"{value:.1f}% for {minutes:g}+ minutes")
                    indigo.trigger.execute(trig)
            else:
                self.resource_since.pop(key, None)
                self.resource_fired.discard(key)

    def _apply_instance_state(self, dev, status):
        running = RUNNING_STATES.get(status)
        self._update(dev, {"liveState": status})
        if running is None:
            return
        was = bool(dev.states.get("running", False))
        if was != running:
            self._update(dev, {"running": running})
            dev.updateStateOnServer("onOffState", running)
            self._running_changed(dev, self._int_prop(dev, "appId"), was, running, status)

    def _apply_job(self, dev, event, data):
        kind = event.split(".", 1)[1]
        if kind == "started":
            self._update(dev, {"jobStatus": "started"})
        elif kind == "progress":
            self._update(dev, {"jobStatus": str(data.get("status") or "in progress")[:100]})
        elif kind == "completed":
            result = str(data.get("result") or "completed")[:100]
            self._update(dev, {"jobStatus": "idle", "lastJobResult": f"completed: {result}"})
            self.next_poll = min(self.next_poll, time.time() + 5)
        elif kind == "failed":
            err = str(data.get("error") or "unknown error")[:100]
            self._update(dev, {"jobStatus": "idle", "lastJobResult": f"failed: {err}"})
            self.logger.error(f"{dev.name}: Appbox job failed: {err}")
            self._fire("appJobFailed", dev.id)
            self.next_poll = min(self.next_poll, time.time() + 5)

    # ======================================================== ConfigUI lists

    def boxList(self, filter="", valuesDict=None, typeId="", targetId=0):
        if self.api is None:
            return [("0", "Enter an API key in the plugin config first")]
        try:
            boxes = self._cached("boxes", self.api.list_appboxes)
        except AppboxAPIError as exc:
            return [("0", f"Error: {exc}")]
        return [(str(b["id"]), f"{b.get('name')} ({(b.get('plan') or {}).get('name', 'plan ?')})")
                for b in boxes] or [("0", "No Appboxes found")]

    def appList(self, filter="", valuesDict=None, typeId="", targetId=0):
        if self.api is None:
            return [("0", "Enter an API key in the plugin config first")]
        try:
            apps = self._cached("apps", self.api.list_apps)
            boxes = {b["id"]: b.get("name") for b in self._cached("boxes", self.api.list_appboxes)}
        except AppboxAPIError as exc:
            return [("0", f"Error: {exc}")]
        items = [(str(a["id"]),
                  f"{(a.get('app') or {}).get('name', 'App')} on {boxes.get(a.get('appbox_id'), '?')}"
                  f" ({a.get('status')})")
                 for a in apps]
        return sorted(items, key=lambda i: i[1].lower()) or [("0", "No installed apps found")]

    def customActionList(self, filter="", valuesDict=None, typeId="", targetId=0):
        if self.api is None or not targetId or targetId not in indigo.devices:
            return [("0", "Select an app device first")]
        app_id = self._int_prop(indigo.devices[targetId], "appId")
        try:
            actions = self.api.list_custom_actions(app_id)
        except AppboxAPIError as exc:
            return [("0", f"Error: {exc}")]
        return [(str(a["id"]), a.get("label") or f"Action {a['id']}") for a in actions] \
            or [("0", "This app has no API-enabled custom actions")]

    def appDeviceListAny(self, filter="", valuesDict=None, typeId="", targetId=0):
        return [("any", "Any app")] + [(str(d.id), d.name) for d in indigo.devices.iter("self.appboxApp")]

    def boxDeviceListAny(self, filter="", valuesDict=None, typeId="", targetId=0):
        return [("any", "Any Appbox")] + [(str(d.id), d.name) for d in indigo.devices.iter("self.appboxBox")]

    def validateDeviceConfigUi(self, valuesDict, typeId, devId):
        if typeId == "appboxNotifications":
            return True, valuesDict
        key = "boxId" if typeId == "appboxBox" else "appId"
        if str(valuesDict.get(key, "0")) in ("", "0"):
            errors = indigo.Dict()
            errors[key] = "Choose one from the list."
            return False, valuesDict, errors
        valuesDict["address"] = valuesDict[key]
        return True, valuesDict

    # ================================================================ actions

    def _app_op(self, dev, operation):
        if self.api is None:
            self.logger.error("No Appbox API key configured")
            return
        app_id = self._int_prop(dev, "appId")
        try:
            self.api.app_operation(app_id, operation)
        except AppboxAPIError as exc:
            if exc.err_type == "missing_scope":
                self.logger.error(f"{dev.name}: API key needs {', '.join(exc.missing_scopes)} to {operation}")
            elif exc.status == 409:
                self.logger.warning(f"{dev.name}: {operation} refused: {exc}")
            else:
                self.logger.error(f"{dev.name}: {operation} failed: {exc}")
            return
        if operation in ("stop", "restart", "freeze"):
            self.recent_commands[app_id] = time.time()
        self.logger.info(f"{dev.name}: {operation} sent")
        self.next_poll = time.time() + 15   # check the result shortly

    def actionControlDevice(self, action, dev):
        if action.deviceAction == indigo.kDeviceAction.TurnOn:
            self._app_op(dev, "unfreeze" if dev.states.get("frozen") else "start")
        elif action.deviceAction == indigo.kDeviceAction.TurnOff:
            self._app_op(dev, "stop")
        elif action.deviceAction == indigo.kDeviceAction.Toggle:
            self._app_op(dev, "stop" if dev.onState else
                         ("unfreeze" if dev.states.get("frozen") else "start"))

    def actionControlUniversal(self, action, dev):
        if action.deviceAction == indigo.kUniversalAction.RequestStatus:
            self.next_poll = 0
            self.next_session_poll = 0

    def actionAppOperation(self, action, dev):
        op = {"restartApp": "restart", "freezeApp": "freeze",
              "unfreezeApp": "unfreeze"}.get(action.pluginTypeId)
        if op:
            self._app_op(dev, op)

    def actionUpdateApp(self, action, dev):
        if self.api is None:
            return
        try:
            res = self.api.update_app_to_default(self._int_prop(dev, "appId"))
        except AppboxAPIError as exc:
            self.logger.error(f"{dev.name}: update failed: {exc}")
            return
        target = (res.get("target_version") or {})
        self.logger.info(f"{dev.name}: updating from {res.get('previous_version', '?')} "
                         f"to {target.get('version', target.get('id', 'latest'))}")
        self.recent_commands[self._int_prop(dev, "appId")] = time.time()
        self.next_poll = time.time() + 30

    def actionRunCustom(self, action, dev):
        if self.api is None:
            return
        props = action.props
        try:
            fields = json.loads(props.get("fieldsJson") or "{}")
            if not isinstance(fields, dict):
                raise ValueError
        except ValueError:
            self.logger.error(f"{dev.name}: custom action fields must be a JSON object, e.g. {{\"name\": \"value\"}}")
            return
        try:
            res = self.api.run_custom_action(self._int_prop(dev, "appId"),
                                             int(props.get("customActionId", 0)),
                                             fields=fields or None,
                                             confirm=bool(props.get("confirm")))
        except (AppboxAPIError, ValueError) as exc:
            self.logger.error(f"{dev.name}: custom action failed: {exc}")
            return
        self.logger.info(f"{dev.name}: custom action {res.get('status', 'sent')}")

    def actionMarkNotificationsRead(self, action=None, dev=None):
        if self._session_call("notifications", self.session.mark_all_notifications_read) is None:
            self.logger.error("Couldn't mark Appbox notifications read (is live stats signed in?)")
            return
        for d in self._devices("appboxNotifications"):
            self._update(d, {"unreadCount": 0})
        self.logger.info("Appbox notifications marked as read")

    def actionRefresh(self, action=None, dev=None):
        self.next_poll = 0
        self.next_session_poll = 0

    # ================================================================ menus

    def menuRefresh(self):
        self.actionRefresh()
        self.logger.info("Appbox refresh requested")

    def menuCreateDevices(self):
        if self.api is None:
            self.logger.error("No Appbox API key configured")
            return
        try:
            boxes = self.api.list_appboxes()
            apps = self.api.list_apps()
        except AppboxAPIError as exc:
            self.logger.error(f"Couldn't list Appboxes and apps: {exc}")
            return
        created = self._create_missing_devices(boxes, apps)
        if not created:
            self.logger.info("Every Appbox and installed app already has a device")

    def menuRenameDevices(self):
        """Rename existing devices to match the current templates."""
        if self.api is None:
            self.logger.error("No Appbox API key configured")
            return
        try:
            boxes = self.api.list_appboxes()
            apps = self.api.list_apps()
        except AppboxAPIError as exc:
            self.logger.error(f"Couldn't list Appboxes and apps: {exc}")
            return
        boxes_by_id = {b.get("id"): b for b in boxes}
        apps_by_id = {a.get("id"): a for a in apps}
        plan = []
        for dev in indigo.devices.iter("self.appboxBox"):
            box = boxes_by_id.get(self._int_prop(dev, "boxId"))
            if box:
                plan.append((dev, self._render_name("boxNameTemplate", DEFAULT_BOX_TEMPLATE,
                                                    self._box_values(box))))
        for dev in indigo.devices.iter("self.appboxApp"):
            app = apps_by_id.get(self._int_prop(dev, "appId"))
            if app:
                plan.append((dev, self._render_name("appNameTemplate", DEFAULT_APP_TEMPLATE,
                                                    self._app_values(app, boxes_by_id))))
        notices = (self.pluginPrefs.get("noticesName") or "").strip() or DEFAULT_NOTICES_NAME
        for dev in indigo.devices.iter("self.appboxNotifications"):
            plan.append((dev, notices))

        renamed = 0
        for dev, wanted in plan:
            if dev.name == wanted:
                continue
            new = self._unique_name(wanted, exclude_id=dev.id)
            old = dev.name
            try:
                dev.name = new
                dev.replaceOnServer()
                self.logger.info(f"Renamed '{old}' to '{new}'")
                renamed += 1
            except Exception as exc:
                self.logger.error(f"Couldn't rename '{old}': {exc}")
        if not renamed:
            self.logger.info("All Appbox devices already match the name templates")

    def menuTestKey(self):
        if self.api is None:
            self.logger.error("No Appbox API key configured")
            return
        try:
            key = self.api.get_key()
        except AppboxAPIError as exc:
            self.logger.error(f"API key test failed: {exc}")
            return
        self.logger.info(f"API key '{key.get('name')}' ({key.get('key_prefix')}…) OK. "
                         f"Scopes: {', '.join(key.get('scopes') or []) or 'none'}. "
                         f"Expires: {key.get('expires_at') or 'never'}")

    def menuReconnectLive(self):
        self.two_factor_blocked = False
        self.next_login_allowed = 0
        self._stop_live_clients()
        self.next_session_poll = 0
        self.logger.info("Reconnecting Appbox live stats")

    def menuToggleDebug(self):
        self.debug = not self.debug
        self.pluginPrefs["showDebugInfo"] = self.debug
        self.logger.info(f"Debug logging {'on' if self.debug else 'off'}")
