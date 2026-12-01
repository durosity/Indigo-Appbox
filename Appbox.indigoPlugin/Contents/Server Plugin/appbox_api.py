"""
Client for the official Appbox Developer API.

Base URL: https://api.appbox.co/developer/v1
Auth:     X-API-Key: abx_sk_live_...   (scoped key from Account -> API keys)

Everything here is documented by Appbox's published OpenAPI spec, so it is the
stable half of the plugin. Storage used and bandwidth are NOT in this API; see
appbox_live.py for those.
"""

import uuid

import requests

BASE_URL = "https://api.appbox.co/developer/v1"
USER_AGENT = "Indigo-Appbox-Plugin/1.0"


class AppboxAPIError(Exception):
    """Raised for any non-2xx response or network failure."""

    def __init__(self, message, status=None, err_type=None, details=None):
        super().__init__(message)
        self.status = status
        self.err_type = err_type
        self.details = details or {}

    @property
    def missing_scopes(self):
        return list(self.details.get("missing_scopes") or [])


class AppboxAPI:
    def __init__(self, api_key, logger, timeout=20):
        self.logger = logger
        self.timeout = timeout
        self.http = requests.Session()
        self.http.headers.update({
            "X-API-Key": api_key.strip(),
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        })

    # ------------------------------------------------------------------ core

    def _request(self, method, path, params=None, json_body=None, idempotent=False):
        headers = {}
        if idempotent:
            # Mutations that run app commands accept an Idempotency-Key; a fresh
            # one per real user action stops accidental double-runs on retry.
            headers["Idempotency-Key"] = f"indigo-appbox:{uuid.uuid4()}"
        url = BASE_URL + path
        try:
            r = self.http.request(method, url, params=params, json=json_body,
                                  headers=headers, timeout=self.timeout)
        except requests.Timeout as exc:
            raise AppboxAPIError("Appbox didn't respond in time") from exc
        except requests.ConnectionError as exc:
            raise AppboxAPIError("couldn't connect to Appbox") from exc
        except requests.RequestException as exc:
            raise AppboxAPIError(f"network error ({type(exc).__name__})") from exc

        self.logger.debug(f"API {method} {path} -> HTTP {r.status_code}")

        if r.status_code >= 400:
            err = {}
            try:
                err = (r.json() or {}).get("error") or {}
            except ValueError:
                pass
            raise AppboxAPIError(
                err.get("message") or f"HTTP {r.status_code}",
                status=r.status_code,
                err_type=err.get("type"),
                details=err.get("details"),
            )
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError as exc:
            raise AppboxAPIError(f"Non-JSON response from {path}") from exc

    def _paged(self, path, params=None):
        """Fetch every page of a list endpoint (per_page max is 100)."""
        items = []
        page = 1
        while True:
            p = dict(params or {})
            p.update(page=page, per_page=100)
            body = self._request("GET", path, params=p)
            items.extend(body.get("data") or [])
            pagination = body.get("pagination") or {}
            total_pages = int(pagination.get("total_pages") or 1)
            if page >= total_pages:
                return items
            page += 1

    # ------------------------------------------------------------- read-only

    def get_key(self):
        return self._request("GET", "/key").get("data") or {}

    def list_appboxes(self):
        return self._paged("/appboxes")

    def list_apps(self, appbox_id=None):
        params = {"appbox_id": appbox_id} if appbox_id else None
        return self._paged("/apps", params)

    def list_custom_actions(self, app_id):
        return self._paged(f"/apps/{app_id}/custom-actions")

    # ------------------------------------------------------------- mutations

    def app_operation(self, app_id, operation):
        """operation: start | stop | restart | freeze | unfreeze"""
        if operation not in ("start", "stop", "restart", "freeze", "unfreeze"):
            raise ValueError(f"Unknown operation {operation}")
        return self._request("POST", f"/apps/{app_id}/{operation}",
                             idempotent=True).get("data") or {}

    def update_app_to_default(self, app_id):
        """Same as the dashboard's Update button."""
        return self._request("POST", f"/apps/{app_id}/version",
                             json_body={"version": "default"},
                             idempotent=True).get("data") or {}

    def run_custom_action(self, app_id, action_id, fields=None, confirm=False):
        body = {}
        if fields:
            body["fields"] = fields
        if confirm:
            body["confirm"] = True
        return self._request("POST",
                             f"/apps/{app_id}/custom-actions/{action_id}/execute",
                             json_body=body, idempotent=True).get("data") or {}

    def list_domains(self):
        """Needs the domains:read scope."""
        return self._paged("/domains")
