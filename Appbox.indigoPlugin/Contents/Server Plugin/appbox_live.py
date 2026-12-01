"""
Live storage / bandwidth stats via the Appbox dashboard's own plumbing.

UNOFFICIAL: these are the endpoints the www.appbox.co dashboard uses, not the
published Developer API. They may change without notice; the plugin treats
everything here as optional and degrades gracefully.

Observed (Nov 2026):
  Login     POST https://api.appbox.co/v1/users/authenticate/username
            {email, password, firstname:"", lastname:""}
            -> Set-Cookie: authorization_token=...   (dashboard keeps it 30 days)
            -> or {"requires_2fa": true, "two_factor_token": "..."}
  Boxes     GET  https://api.appbox.co/v1/cylos/   (cookie auth)
            -> {"totalCount": n, "items": [{id, cyloname, server_name,
                 storage_limit, low_quota, is_throttled, ...}]}
  Live      wss://<server_name>.appbox.co/ws       (cookie auth)
            send {"action":"subscribe","channel":"cylo:<id>"}
            send {"action":"stats_range","channel":"cylo:<id>","range":"30d"}
            recv {"channel","event":"quota.update","data":{cylo_id, used_gb,
                  soft_gb, hard_gb}}                              ~every 10 s
            recv {"channel","event":"stats.update","data":{cylo_id, range,
                  disk_history[], diskio_history[], network_history[],
                  upload_total_bytes, download_total_bytes}}       ~every 20 s
            send {"action":"subscribe","channel":"instance:<app id>"}
            send {"action":"container_stats_range","channel":"instance:<id>","range":"1h"}
            recv {"event":"container_stats.update","data":{instance_id, range,
                  cpu_history[{timestamp,value}]  (CPU %),
                  mem_history[{timestamp,value}]  (RAM %),
                  diskio_history[{timestamp,read,write}]  (MB/s),
                  network_history[{timestamp,download,upload}]  (Mbps)}}
                  -> only sent in reply to container_stats_range, so re-ask
  Central   wss://api.appbox.co/ws-api   (cookie auth; user-level events)
            notification.created, notification.unread_count, migration.*,
            cylo.quota.low/normal, cylo.throttle.changed, user.session_expired
            (job.* and instance.state can arrive on either socket)
  Apps      GET  /v1/apps/instances?limit=999        {items:[{id, cylo_id,
                 server_name, display_name, state, ...}]}
  Ports     GET  https://<server_name>.appbox.co/v1/ports/<id>
                 {success, data:[{internal_port, host_port, protocol, ...}]}
  Notices   GET  /v1/notifications?orderby=-id&limit=n
                 {items:[{id,type,action,content,relid,unread,created_at}],
                  unread, totalCount}
            POST /v1/notifications/all/read
  Abuse     GET  /v1/abuse     {items:[{id, cylo_id, subject, status(int),
                 created_at, ...}], totalCount}
"""

import json
import re
import threading
import time

import requests

try:
    import websocket  # websocket-client
except ImportError:  # handled by the plugin with a single log line
    websocket = None

API_BASE = "https://api.appbox.co/v1"
WS_DOMAIN = "appbox.co"
ORIGIN = "https://www.appbox.co"
USER_AGENT = "Indigo-Appbox-Plugin/1.0"


class AuthError(Exception):
    """Session token missing/expired, or login rejected."""


class TwoFactorRequired(Exception):
    """Login needs a 2FA code. Not supported yet; kept for the future."""

    def __init__(self, two_factor_token=""):
        super().__init__("Appbox account requires two-factor authentication")
        self.two_factor_token = two_factor_token


# ---------------------------------------------------------------------- REST

def _describe_network_error(exc):
    """Short, readable text instead of urllib3's full HTTPSConnectionPool dump."""
    if isinstance(exc, requests.Timeout):
        return "Appbox didn't respond in time"
    if isinstance(exc, requests.ConnectionError):
        return "couldn't connect to Appbox"
    return f"network error ({type(exc).__name__})"


class AppboxSession:
    def __init__(self, logger, token=None, timeout=30):
        self.logger = logger
        self.token = token or None
        self.timeout = timeout

    def login(self, email, password):
        try:
            r = requests.post(
                f"{API_BASE}/users/authenticate/username",
                json={"email": email, "password": password,
                      "firstname": "", "lastname": ""},
                headers={"Accept": "application/json", "User-Agent": USER_AGENT},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise ConnectionError(_describe_network_error(exc)) from exc

        try:
            data = r.json() or {}
        except ValueError:
            data = {}

        if not r.ok:
            err = data.get("error")
            msg = (err.get("message") if isinstance(err, dict) else None) \
                or data.get("message") or f"HTTP {r.status_code}"
            raise AuthError(f"Login rejected: {msg}")

        if data.get("requires_2fa"):
            raise TwoFactorRequired(data.get("two_factor_token") or "")

        token = r.cookies.get("authorization_token")
        if not token:
            m = re.search(r"authorization_token=([^;]+)", r.headers.get("Set-Cookie", ""))
            token = m.group(1) if m else None
        if not token or token == "0":
            raise AuthError("Login succeeded but Appbox returned no session token")
        self.token = token
        return token

    def complete_two_factor(self, two_factor_token, code):
        # Placeholder so 2FA can be added without restructuring the plugin.
        raise NotImplementedError("2FA login is not implemented yet")

    def _get(self, path):
        return self._request("GET", f"{API_BASE}{path}")

    def _request(self, method, url):
        if not self.token:
            raise AuthError("No session token")
        r = None
        for attempt in (1, 2):
            try:
                r = requests.request(
                    method, url,
                    cookies={"authorization_token": self.token},
                    headers={"Accept": "application/json", "User-Agent": USER_AGENT,
                             "Origin": ORIGIN},
                    timeout=self.timeout,
                )
                break
            except (requests.Timeout, requests.ConnectionError) as exc:
                # One retry for GETs: Appbox's dashboard API is occasionally slow.
                if attempt == 2 or method != "GET":
                    raise ConnectionError(_describe_network_error(exc)) from exc
                self.logger.debug(f"Appbox {url} timed out; retrying once")
                time.sleep(2)
            except requests.RequestException as exc:
                raise ConnectionError(_describe_network_error(exc)) from exc
        if r.status_code >= 500:
            raise ConnectionError(f"Appbox returned HTTP {r.status_code}")
        if r.status_code in (401, 403):
            raise AuthError(f"Session rejected (HTTP {r.status_code})")
        if r.status_code >= 400:
            raise ConnectionError(f"HTTP {r.status_code} from {url}")
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            return {}

    def list_cylos(self):
        body = self._get("/cylos/")
        return body.get("items") or []

    def list_instances(self):
        body = self._get("/apps/instances?limit=999")
        return body if isinstance(body, list) else (body.get("items") or [])

    def list_notifications(self, limit=10):
        return self._get(f"/notifications?orderby=-id&limit={int(limit)}")

    def mark_all_notifications_read(self):
        return self._request("POST", f"{API_BASE}/notifications/all/read")

    def list_abuse(self):
        body = self._get("/abuse")
        return body.get("items") or []

    def get_ports(self, server_name, instance_id):
        body = self._request("GET", f"https://{server_name}.{WS_DOMAIN}/v1/ports/{int(instance_id)}")
        return body.get("data") or []


# ------------------------------------------------------- payload summarising

def _latest(points):
    """Newest point of a history array (sorted by ISO timestamp to be safe)."""
    if not points:
        return None
    try:
        return max(points, key=lambda p: p.get("timestamp") or "")
    except (TypeError, AttributeError):
        return None


def summarise_quota(data):
    """quota.update -> plain numbers (GB, decimal)."""
    out = {}
    for src, dst in (("used_gb", "used_gb"), ("soft_gb", "soft_gb"), ("hard_gb", "hard_gb")):
        val = data.get(src)
        if isinstance(val, (int, float)):
            out[dst] = float(val)
    return out


def summarise_stats(data):
    """stats.update -> totals and most recent sample values.

    Totals are only meaningful for the range they were computed over, so the
    range is returned alongside and the caller decides whether to use them.
    """
    out = {"range": data.get("range")}
    up = data.get("upload_total_bytes")
    down = data.get("download_total_bytes")
    if isinstance(up, (int, float)):
        out["upload_total_bytes"] = up
    if isinstance(down, (int, float)):
        out["download_total_bytes"] = down

    net = _latest(data.get("network_history") or [])
    if net:
        # Dashboard treats these as Mbps averaged over each history bucket.
        out["recent_upload_mbps"] = float(net.get("upload") or 0)
        out["recent_download_mbps"] = float(net.get("download") or 0)
        out["network_sample_time"] = net.get("timestamp")

    dio = _latest(data.get("diskio_history") or [])
    if dio and isinstance(dio.get("io_util"), (int, float)):
        out["disk_io_util"] = float(dio["io_util"])
    return out


def _point_at_or_before(points, target_iso):
    best = None
    for p in points:
        ts = p.get("timestamp") or ""
        if ts <= target_iso and (best is None or ts > best.get("timestamp", "")):
            best = p
    return best


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def summarise_storage_trend(data):
    """From a 30d stats.update disk_history: growth per day/week in bytes.

    Returns {} if there isn't enough history. Compares the newest sample with
    the newest one at least 24 h / 7 d older.
    """
    from datetime import datetime, timedelta
    pts = [p for p in (data.get("disk_history") or [])
           if isinstance(p.get("used"), (int, float)) and p.get("timestamp")]
    latest = _latest(pts)
    if not latest:
        return {}
    try:
        now = datetime.strptime(latest["timestamp"][:19], "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        return {}
    out = {"used_bytes": float(latest["used"])}
    day = _point_at_or_before(pts, _iso(now - timedelta(hours=24)))
    week = _point_at_or_before(pts, _iso(now - timedelta(days=7)))
    if day:
        out["growth_day_bytes"] = float(latest["used"]) - float(day["used"])
    if week:
        out["growth_week_bytes"] = float(latest["used"]) - float(week["used"])
    return out


def summarise_container(data):
    """container_stats.update -> newest CPU %, RAM %, disk MB/s, network Mbps."""
    out = {"range": data.get("range")}
    cpu = _latest(data.get("cpu_history") or [])
    if cpu and isinstance(cpu.get("value"), (int, float)):
        out["cpu_pct"] = float(cpu["value"])
    mem = _latest(data.get("mem_history") or [])
    if mem and isinstance(mem.get("value"), (int, float)):
        out["mem_pct"] = float(mem["value"])
    dio = _latest(data.get("diskio_history") or [])
    if dio:
        out["disk_read_mbs"] = float(dio.get("read") or 0)
        out["disk_write_mbs"] = float(dio.get("write") or 0)
    net = _latest(data.get("network_history") or [])
    if net:
        out["net_down_mbps"] = float(net.get("download") or 0)
        out["net_up_mbps"] = float(net.get("upload") or 0)
    # An app that's stopped returns empty histories; report that rather than zeros.
    out["has_data"] = any(k in out for k in ("cpu_pct", "mem_pct", "net_down_mbps"))
    return out


ABUSE_STATUS_LABELS = {
    -1: "New",
    0: "Closed by you (files deleted)",
    1: "Waiting for your response (files quarantined)",
    2: "Closed automatically (files deleted)",
    3: "Closed automatically (files not found)",
    4: "Closed automatically (Appbox no longer exists)",
    5: "Under manual investigation",
    6: "Under manual investigation",
    7: "Searching for data",
    8: "Closed by Appbox staff",
    9: "Under manual investigation",
    10: "Under manual investigation",
    11: "Under manual investigation",
    12: "Closed by complainant",
}
ABUSE_CLOSED = {0, 2, 3, 4, 8, 12}


# ----------------------------------------------------------------- WebSocket

class LiveStatsClient:
    """One persistent WebSocket, with exponential backoff.

    server_name is an Appbox server (cylo14.ata...) for per-box/per-app stats,
    or CENTRAL for the account-wide notification socket on api.appbox.co.
    """

    STATS_RANGE = "30d"
    CONTAINER_RANGE = "1h"
    CENTRAL = "central"

    def __init__(self, server_name, cylo_ids, token, on_event, on_status, logger,
                 instance_ids=()):
        self.server_name = server_name
        self.cylo_ids = sorted(set(cylo_ids))
        self.instance_ids = sorted(set(instance_ids))
        self.token = token
        self.on_event = on_event      # fn(event:str, data:dict)
        self.on_status = on_status    # fn(server_name, status:str)
        self.logger = logger
        self.url = (f"wss://api.{WS_DOMAIN}/ws-api" if server_name == self.CENTRAL
                    else f"wss://{server_name}.{WS_DOMAIN}/ws")

        self._stop = threading.Event()
        self._ws = None
        self._thread = None
        self.connected = False
        self.last_message = 0.0
        self.empty_sessions = 0       # sessions that closed without any message

    # -- lifecycle

    def start(self):
        self._thread = threading.Thread(target=self._run, name=f"appbox-ws-{self.server_name}",
                                        daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self.kick()

    def kick(self):
        """Force the current connection closed; the run loop reconnects."""
        ws = self._ws
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass

    def channels(self):
        return [f"cylo:{c}" for c in self.cylo_ids] + [f"instance:{i}" for i in self.instance_ids]

    def request_range(self):
        if self.server_name == self.CENTRAL:
            return
        for cid in self.cylo_ids:
            self._send({"action": "stats_range", "channel": f"cylo:{cid}",
                        "range": self.STATS_RANGE})

    def request_container_stats(self):
        if self.server_name == self.CENTRAL:
            return
        for iid in self.instance_ids:
            self._send({"action": "container_stats_range", "channel": f"instance:{iid}",
                        "range": self.CONTAINER_RANGE})

    # -- internals

    def _send(self, obj):
        ws = self._ws
        if ws is None or not self.connected:
            return
        try:
            ws.send(json.dumps(obj))
        except Exception as exc:
            self.logger.debug(f"Live stats send failed on {self.server_name}: {exc}")

    def _run(self):
        attempt = 0
        while not self._stop.is_set():
            got_message = [False]

            def on_open(ws):
                self.connected = True
                self.last_message = time.time()
                self.logger.debug(f"Live stats connected to {self.server_name}")
                for channel in self.channels():
                    ws.send(json.dumps({"action": "subscribe", "channel": channel}))
                self.request_range()
                self.request_container_stats()
                self.on_status(self.server_name, "connected")

            def on_message(ws, message):
                self.last_message = time.time()
                try:
                    msg = json.loads(message)
                except (ValueError, TypeError):
                    return  # pongs and other non-JSON chatter
                got_message[0] = True
                event = msg.get("event")
                data = msg.get("data")
                if event and isinstance(data, dict):
                    try:
                        self.on_event(event, data)
                    except Exception as exc:
                        self.logger.exception(f"Error handling live event {event}: {exc}")

            def on_error(ws, error):
                self.logger.debug(f"Live stats error on {self.server_name}: {error}")

            def on_close(ws, code, reason):
                self.connected = False
                self.logger.debug(f"Live stats closed on {self.server_name}: {code} {reason}")

            self._ws = websocket.WebSocketApp(
                self.url,
                header=[f"Origin: {ORIGIN}", f"User-Agent: {USER_AGENT}"],
                cookie=f"authorization_token={self.token}",
                on_open=on_open, on_message=on_message,
                on_error=on_error, on_close=on_close,
            )
            try:
                self._ws.run_forever(ping_interval=60, ping_timeout=30)
            except Exception as exc:
                self.logger.debug(f"Live stats run_forever raised: {exc}")
            self.connected = False
            self._ws = None

            if self._stop.is_set():
                break

            if got_message[0]:
                attempt = 0
                self.empty_sessions = 0
            else:
                attempt += 1
                self.empty_sessions += 1
            self.on_status(self.server_name, "disconnected")

            delay = min(300, 5 * (2 ** min(attempt, 6)))
            self.logger.debug(f"Live stats reconnecting to {self.server_name} in {delay}s")
            self._stop.wait(delay)
