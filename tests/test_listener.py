"""The listener that proves the target made the request."""

import urllib.request

from egress.collect.listener import Listener


def test_the_listener_records_the_path_it_receives():
    listener = Listener("127.0.0.1", 0).start()
    try:
        urllib.request.urlopen(listener.url("abc123"), timeout=5).read()
        assert "/abc123" in listener.seen
    finally:
        listener.stop()


def test_a_token_that_never_arrives_is_not_seen():
    listener = Listener("127.0.0.1", 0).start()
    try:
        assert listener.seen == []
    finally:
        listener.stop()
