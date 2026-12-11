"""Fake transport for ticket 07a (test double, no network).

resolve(url) -> fixed IP; analyze(url, ip) -> the four captured observations.
"""
import copy
import json
from pathlib import Path

_DATA = json.loads(
    (Path(__file__).with_name("e2e_observations.json")).read_text(encoding="utf-8")
)


class FakeTransport:
    def resolve(self, url):
        return _DATA["ip"]

    def analyze(self, url, ip):
        return copy.deepcopy(_DATA["observations"])