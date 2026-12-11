"""Injectable HTTP transport: no client, no retries, no magic."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Response:
    url: str
    status: int
    headers: dict
    body: str = ""


class Transport:
    """Base for transports; subclasses implement __call__(url) -> Response."""

    def __call__(self, url):
        raise NotImplementedError