"""The TLS probe is counted for the target only, never for the sources."""


def test_probes_for_counts_only_the_asked_host():
    from egress.collect.impersonate import ImpersonatedTransport

    transport = ImpersonatedTransport()
    transport._sans["target.example"] = ()
    transport._sans["crt.sh"] = ()
    assert transport.probes_for("target.example") == 1
    assert transport.probes_for("elsewhere.example") == 0


def test_a_missing_host_never_counts():
    from egress.collect.impersonate import ImpersonatedTransport

    assert ImpersonatedTransport().probes_for("") == 0