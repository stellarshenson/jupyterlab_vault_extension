"""Client for the extension auth routes used by the jupyterlab-vault auth CLI.

It discovers the Jupyter server and its token exactly as vault/client.request does,
marks the call as CLI usage so the server does not count web usage twice, and maps an
unreachable route to one terse line naming the route.
"""

import json
import urllib.parse

from .. import cli as _cli
from . import _one_line

REQUEST_TIMEOUT = 10
# The old bridge CLI gave these commands ten minutes for an unlock wait and AWS calls.
RENEW_TIMEOUT = 480
PORTAL_TIMEOUT = 180


class AuthClientError(Exception):
    """A refused or unreachable auth route as one line; unreachable commands write nothing."""

    def __init__(self, message, code=None, unreachable=False):
        super().__init__(message)
        self.code = code
        self.unreachable = unreachable


def server(action):
    """(base_url, token) for the auth routes; a refusal names the route to call."""
    try:
        return _cli._server()
    except SystemExit as e:
        raise AuthClientError(
            f"cannot reach the auth route {action}: {_one_line(str(e))}",
            "no-server", unreachable=True) from None


def request(method, action, body=None, params=None, timeout=REQUEST_TIMEOUT,
            token=False, relay_token=None):
    """Call auth/<action>; returns the JSON answer, or None for an empty one."""
    base, auth_token = server(action)
    url = f"{base}/jupyterlab-vault-extension/auth/{action}"
    if params:
        url += "?" + urllib.parse.urlencode(params)
    headers = {"Content-Type": "application/json", "X-AWS-Bridge-CLI": "1"}
    if token:
        headers["X-AWS-Bridge-Token"] = "1"
    if relay_token is not None:
        headers["X-Auth-Relay-Token"] = relay_token
    if auth_token:
        headers["Authorization"] = f"token {auth_token}"
    try:
        raw, failure = _cli._loopback_call(url, headers, body, method, timeout)
    except OSError as e:
        reason = getattr(e, "reason", e)
        raise AuthClientError(
            f"cannot reach the auth route {action} at {base} ({reason}) - is JupyterLab running?",
            "no-server", unreachable=True) from None
    if failure is not None:
        e, answer = failure
        message = answer.get("error")
        if isinstance(message, str):
            message = _one_line(message)
        if e.code == 404:
            if message and message != "not found":
                raise AuthClientError(message, "not-found") from None
            raise AuthClientError(
                f"the auth route {action} is unreachable (HTTP 404) - is the extension loaded?",
                "unreachable", unreachable=True) from None
        raise AuthClientError(
            message or f"the auth route {action} answered HTTP {e.code} {e.reason}",
            str(e.code)) from None
    try:
        return json.loads(raw) if raw else None
    except ValueError:
        raise AuthClientError(
            f"the answer of {base} to auth/{action} is not JSON", "server") from None
