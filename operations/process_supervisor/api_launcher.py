"""Candidate-only PersistGuard API configuration.

No executable entry point is enabled until the isolated
candidate environment has passed operational preflight.
"""

import os

import uvicorn


API_APPLICATION = "persistguard.api:app"
API_HOST = "127.0.0.1"


def build_api_config(
    *,
    port,
    candidate_only=False,
):
    if candidate_only is not True:
        raise ValueError(
            "Explicit candidate authorization required"
        )

    if os.name != "nt":
        raise RuntimeError(
            "Windows candidate platform required"
        )

    if (
        type(port) is not int
        or not 1024 <= port <= 65535
    ):
        raise ValueError(
            "Invalid candidate API port"
        )

    return uvicorn.Config(
        app=API_APPLICATION,
        host=API_HOST,
        port=port,
        workers=1,
        reload=False,
        lifespan="on",
        timeout_graceful_shutdown=None,
        access_log=False,
        proxy_headers=False,
        log_level="info",
    )
