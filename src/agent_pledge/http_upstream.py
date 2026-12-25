"""Send MCP requests to a configured Streamable HTTP endpoint."""

from __future__ import annotations

import http.client
import json
import socket
import urllib.parse
from contextlib import closing, contextmanager
from typing import Any, Dict, Iterator, Optional, Tuple


class UpstreamHTTPError(Exception):
    def __init__(self, status: int, headers: Dict[str, str], body: bytes) -> None:
        super().__init__(f"Upstream MCP server returned HTTP {status}")
        self.status = status
        self.headers = headers
        self.body = body


class MCPHttpUpstream:
    def __init__(self, url: str) -> None:
        target = urllib.parse.urlsplit(url)
        if (
            target.scheme not in ("http", "https")
            or not target.hostname
            or target.username is not None
            or target.fragment
        ):
            raise ValueError("Upstream URL must be an http(s) MCP endpoint without credentials or a fragment")
        self._host = target.hostname
        self._port = target.port
        self._path = urllib.parse.urlunsplit(("", "", target.path or "/", target.query, ""))
        self._connection = (
            http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection
        )

    @contextmanager
    def _request(
        self, method: str, headers: Dict[str, str], body: Optional[bytes] = None
    ) -> Iterator[Tuple[http.client.HTTPResponse, socket.socket]]:
        connection = self._connection(self._host, self._port, timeout=15)
        try:
            connection.request(method, self._path, body, headers)
            upstream_socket = connection.sock
            with closing(connection.getresponse()) as response:
                yield response, upstream_socket
        finally:
            connection.close()

    @staticmethod
    def _forward_headers(client_headers: Dict[str, str]) -> Dict[str, str]:
        return {
            name: value
            for name, value in client_headers.items()
            if name in ("authorization", "origin") or name.startswith("mcp-")
        }

    @staticmethod
    def _check_status(response: http.client.HTTPResponse, headers: Dict[str, str]) -> None:
        session_id = response.getheader("Mcp-Session-Id")
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        if not 200 <= response.status < 300:
            for name in ("Content-Type", "WWW-Authenticate", "Retry-After", "Allow"):
                value = response.getheader(name)
                if value:
                    headers[name] = value
            status = response.status if response.status >= 400 else 502
            raise UpstreamHTTPError(status, headers, response.read())

    def send(
        self,
        message: Dict[str, Any],
        client_headers: Dict[str, str],
        response_headers: Dict[str, str],
    ) -> Dict[str, Any]:
        headers = self._forward_headers(client_headers)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"
        body = json.dumps(message).encode("utf-8")
        with self._request("POST", headers, body) as (response, _):
            self._check_status(response, response_headers)

            if "id" not in message or "method" not in message:
                return {}

            if response.headers.get_content_type() == "text/event-stream":
                return self._read_sse_result(response, message["id"])

            result = json.load(response)
            if not isinstance(result, dict) or result.get("id") != message["id"] or "id" not in result:
                raise ValueError("Invalid response to upstream MCP request")
            return result

    @contextmanager
    def open_stream(
        self, client_headers: Dict[str, str]
    ) -> Iterator[Tuple[http.client.HTTPResponse, socket.socket, Dict[str, str]]]:
        headers = self._forward_headers(client_headers)
        headers["Accept"] = client_headers.get("accept", "")
        if "last-event-id" in client_headers:
            headers["Last-Event-ID"] = client_headers["last-event-id"]
        response_headers: Dict[str, str] = {}
        with self._request("GET", headers) as (response, upstream_socket):
            self._check_status(response, response_headers)
            if response.status != 200 or response.headers.get_content_type() != "text/event-stream":
                raise ValueError("Upstream MCP endpoint did not return an SSE stream")
            # The handshake has a timeout, but a healthy SSE stream may be idle indefinitely.
            upstream_socket.settimeout(None)
            response_headers["Content-Type"] = response.getheader("Content-Type")
            response_headers["Cache-Control"] = "no-cache"
            yield response, upstream_socket, response_headers

    @staticmethod
    def _read_sse_result(response: http.client.HTTPResponse, request_id: Any) -> Dict[str, Any]:
        data = []
        for line in response:
            line = line.rstrip(b"\r\n")
            if line.startswith(b"data:"):
                data.append(line[5:].removeprefix(b" "))
            elif not line and data:
                event = b"\n".join(data)
                data.clear()
                if not event:
                    continue
                result = json.loads(event)
                if (
                    isinstance(result, dict)
                    and result.get("id") == request_id
                    and ("result" in result or "error" in result)
                ):
                    return result
        raise ValueError("Upstream MCP stream closed before the response arrived")
