"""Fake transport for ticket 07a (test double, no network).

resolve(url) -> fixed IP; analyze(url, ip) -> the four captured observations.
"""
import copy
import json
from importlib import resources

_DATA = json.loads(
    resources.files("egress.fixtures")
    .joinpath("e2e_observations.json")
    .read_text(encoding="utf-8")
)


class FakeTransport:
    def resolve(self, url):
        return _DATA["ip"]

    def analyze(self, url, ip):
        return copy.deepcopy(_DATA["observations"])