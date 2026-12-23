"""Python client for Ekant, self-hosted sandboxes for AI agents.

Uses only the standard library. Every call is one HTTP request to an Ekant
server or coordinator.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

__all__ = ["Ekant", "Sandbox", "ExecResult", "EkantError"]
__version__ = "0.1.0"


class EkantError(Exception):
    """The server refused a request or could not be reached."""

    def __init__(self, status: int, message: str):
        super().__init__(f"{status}: {message}" if status else message)
        self.status = status
        self.message = message


@dataclass
class ExecResult:
    exit_code: Optional[int]
    signal: Optional[int]
    stdout: str
    stderr: str
    stdout_truncated: bool
    stderr_truncated: bool
    timed_out: bool
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


class Ekant:
    """A connection to an Ekant server or coordinator.

    ``url`` and ``api_key`` default to the ``EKANT_URL`` and
    ``EKANT_API_KEY`` environment variables.
    """

    def __init__(self, url: Optional[str] = None, api_key: Optional[str] = None, timeout: float = 120.0):
        self.url = (url or os.environ.get("EKANT_URL") or "http://127.0.0.1:7070").rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("EKANT_API_KEY")
        self.timeout = timeout
        # Ekant usually runs on this machine or a private network: do not
        # send its calls through a proxy from the environment.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    # -- low level ---------------------------------------------------------

    def request(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        raw: Optional[bytes] = None,
        query: Optional[Mapping[str, Any]] = None,
        timeout: Optional[float] = None,
    ) -> Union[Dict[str, Any], bytes, None]:
        url = self.url + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(url, data=data, method=method)
        if self.api_key:
            req.add_header("Authorization", f"Bearer {self.api_key}")
        if raw is None and data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                payload = resp.read()
                kind = resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as e:
            text = e.read().decode(errors="replace")
            try:
                message = json.loads(text).get("error", text)
            except ValueError:
                message = text
            raise EkantError(e.code, message) from None
        except urllib.error.URLError as e:
            raise EkantError(0, f"could not reach {self.url}: {e.reason}") from None
        if not payload:
            return None
        if "application/json" in kind:
            return json.loads(payload)
        return payload

    # -- sandboxes ---------------------------------------------------------

    def create(
        self,
        *,
        image: Optional[str] = None,
        cpus: Optional[int] = None,
        memory_mb: Optional[int] = None,
        ttl_secs: Optional[int] = None,
        template: Optional[str] = None,
        network: Optional[Mapping[str, Any]] = None,
    ) -> "Sandbox":
        body = {
            k: v
            for k, v in dict(
                image=image, cpus=cpus, memory_mb=memory_mb, ttl_secs=ttl_secs, template=template, network=network
            ).items()
            if v is not None
        }
        info = self.request("POST", "/v1/sandboxes", body)
        return Sandbox(self, info)

    def get(self, sandbox_id: str) -> "Sandbox":
        return Sandbox(self, self.request("GET", f"/v1/sandboxes/{sandbox_id}"))

    def list(self) -> List["Sandbox"]:
        out = self.request("GET", "/v1/sandboxes")
        return [Sandbox(self, s) for s in out["sandboxes"]]

    # -- templates ---------------------------------------------------------

    def templates(self) -> List[Dict[str, Any]]:
        return self.request("GET", "/v1/templates")["templates"]

    def delete_template(self, name: str) -> None:
        self.request("DELETE", f"/v1/templates/{urllib.parse.quote(name)}")

    def health(self) -> Dict[str, Any]:
        return self.request("GET", "/healthz")


class Sandbox:
    """One sandbox. Use it as a context manager to remove it at the end."""

    def __init__(self, client: Ekant, info: Dict[str, Any]):
        self.client = client
        self.info = info
        self.id: str = info["id"]

    def __repr__(self) -> str:
        return f"Sandbox({self.id!r})"

    def __enter__(self) -> "Sandbox":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.delete()

    def _path(self, rest: str = "") -> str:
        return f"/v1/sandboxes/{self.id}{rest}"

    def run(
        self,
        cmd: Union[str, Sequence[str]],
        *,
        env: Optional[Mapping[str, str]] = None,
        cwd: Optional[str] = None,
        stdin: Optional[str] = None,
        timeout_secs: Optional[int] = None,
    ) -> ExecResult:
        """Runs a command. A string runs with ``sh -c``; a list runs as is."""
        body: Dict[str, Any] = {"cmd": cmd if isinstance(cmd, str) else list(cmd)}
        if env:
            body["env"] = dict(env)
        if cwd:
            body["cwd"] = cwd
        if stdin is not None:
            body["stdin"] = stdin
        if timeout_secs is not None:
            body["timeout_secs"] = timeout_secs
        wait = (timeout_secs or 60) + 30
        r = self.client.request("POST", self._path("/exec"), body, timeout=max(wait, self.client.timeout))
        return ExecResult(**r)

    def write(self, path: str, data: Union[str, bytes], mode: Optional[int] = None) -> None:
        raw = data.encode() if isinstance(data, str) else bytes(data)
        query = {"path": path, "mode": format(mode, "o") if mode is not None else None}
        self.client.request("PUT", self._path("/files"), raw=raw, query=query)

    def read(self, path: str) -> bytes:
        out = self.client.request("GET", self._path("/files"), query={"path": path})
        return out if isinstance(out, bytes) else b""

    def read_text(self, path: str) -> str:
        return self.read(path).decode()

    def set_network(
        self,
        allow: Sequence[Mapping[str, Any]] = (),
        secrets: Sequence[Mapping[str, Any]] = (),
    ) -> Dict[str, Any]:
        """Replaces the network rules. Empty rules mean no network."""
        return self.client.request("PUT", self._path("/network"), {"allow": list(allow), "secrets": list(secrets)})

    def network(self) -> Dict[str, Any]:
        return self.client.request("GET", self._path("/network"))

    def network_log(self) -> List[Dict[str, Any]]:
        return self.client.request("GET", self._path("/network/log"))["calls"]

    def pause(self) -> None:
        self.info = self.client.request("POST", self._path("/pause"))

    def resume(self) -> None:
        self.info = self.client.request("POST", self._path("/resume"))

    def fork(self, count: int = 1, ttl_secs: Optional[int] = None) -> List["Sandbox"]:
        body: Dict[str, Any] = {"count": count}
        if ttl_secs is not None:
            body["ttl_secs"] = ttl_secs
        out = self.client.request("POST", self._path("/fork"), body)
        return [Sandbox(self.client, s) for s in out["sandboxes"]]

    def save_template(self, name: str) -> Dict[str, Any]:
        return self.client.request("POST", self._path("/template"), {"name": name})

    def kill_all(self) -> int:
        return self.client.request("POST", self._path("/kill"))["killed"]

    def refresh(self) -> Dict[str, Any]:
        self.info = self.client.request("GET", self._path())
        return self.info

    def delete(self) -> None:
        try:
            self.client.request("DELETE", self._path())
        except EkantError as e:
            if e.status != 404:
                raise
