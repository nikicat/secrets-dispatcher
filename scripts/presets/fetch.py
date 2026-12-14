"""Fetches the services' published documents and pages over HTTPS."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

import httpx
from pydantic import BaseModel

# How long to wait for each step of a request. A spec of many megabytes may be slow to arrive.
TIMEOUT = httpx.Timeout(60)


@dataclass(frozen=True)
class Fetcher:
    """Fetches over one client, which keeps its connections open between requests."""

    client: httpx.Client

    def body(self, url: str) -> bytes:
        """Errors when the URL does not answer 2xx."""
        response = self.client.get(url)
        response.raise_for_status()
        return response.content

    def document[M: BaseModel](self, url: str, model: type[M]) -> M:
        """Returns the JSON document at the URL as the model.

        Errors when the URL does not answer 2xx, or the document does not fit the model."""
        return model.model_validate_json(self.body(url))

    def page(self, url: str) -> httpx.Response:
        """Returns the URL's answer, after its redirects."""
        return self.client.get(url)


@contextmanager
def fetching() -> Iterator[Fetcher]:
    """Yields a fetcher whose connections close on exit."""
    with httpx.Client(follow_redirects=True, timeout=TIMEOUT) as client:
        yield Fetcher(client)
