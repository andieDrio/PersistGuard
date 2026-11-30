"""Module entry point for candidate process supervision."""

import logging

from .cli import main


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(levelname)s %(message)s",
    )

    raise SystemExit(main())
