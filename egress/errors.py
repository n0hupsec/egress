"""Typed errors (SPEC §5, §6). Each carries a stable .code."""


class EgressError(Exception):
    code = "E_GENERIC"


class E_NOT_ROOT(EgressError):
    code = "E_NOT_ROOT"


class E_NO_ROUTE(EgressError):
    code = "E_NO_ROUTE"


class E_OBSERVE_WINDOW(EgressError):
    code = "E_OBSERVE_WINDOW"


class E_SELECT_EMPTY(EgressError):
    code = "E_SELECT_EMPTY"


class E_NO_REPORT(EgressError):
    code = "E_NO_REPORT"


class PartitionError(EgressError):
    code = "E_PARTITION"
