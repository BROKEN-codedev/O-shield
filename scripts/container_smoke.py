"""Exercise the running dashboard inside its isolated container."""

import json
import os
from pathlib import Path
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from api import main as api_main

_ORIGIN = "http://127.0.0.1:8000"


def request(path: str, body: bytes | None = None) -> bytes:
    headers = {"Content-Type": "application/json"} if body is not None else {}
    with urlopen(Request(_ORIGIN + path, data=body, headers=headers), timeout=2) as response:
        return response.read()


def main() -> None:
    assert os.getuid() != 0, "The container should run as a non-root user"
    assert "site-packages" in Path(api_main.__file__).parts, "Expected to use the installed package"
    deadline = monotonic() + 15
    while True:
        try:
            health = json.loads(request("/api/health"))
            break
        except URLError:
            if monotonic() >= deadline:
                raise
            sleep(0.25)

    assert health == {"status": "ok", "observation_mode": "fixture"}
    assert b"O-Shield" in request("/")
    assert b"API Explorer" in request("/docs")
    assert request("/assets/app.js")

    report = json.loads(request("/api/scans", b'{"scenario_id":"hardened"}'))
    assert report["scenario"]["id"] == "hardened"
    assert report["score"]["value"] == 100
    try:
        request("/api/scans", b'{"scenario_id":"' + b"x" * 5000 + b'"}')
    except HTTPError as error:
        assert error.code == 413
    else:
        raise AssertionError("The container accepted an oversized scan body")

    print("Container health, packaged assets, fixture scan, and body limit passed.")


if __name__ == "__main__":
    main()
