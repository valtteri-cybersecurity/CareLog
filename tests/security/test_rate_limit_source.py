import copy
import inspect
import pickle

import pytest

from carelog.security import rate_limit_source
from carelog.security.rate_limit_source import TrustedSourceContext
from carelog.security.rate_limit_source import UNKNOWN_SOURCE
from carelog.security.rate_limit_source import trusted_source_from_ingress_address


def test_context_cannot_be_built_with_a_wrong_key():
    with pytest.raises(TypeError):
        TrustedSourceContext("v4:192.0.2.1", object())

    with pytest.raises(TypeError):
        TrustedSourceContext("v4:192.0.2.1", None)


def test_context_cannot_be_built_from_a_non_string_network():
    # Only trusted code holds the module key, so the network type is tested
    # with that key. Any other caller is refused by the key check above.
    trust_key = rate_limit_source._TRUST_KEY

    with pytest.raises(TypeError):
        TrustedSourceContext(b"v4:192.0.2.1", trust_key)

    with pytest.raises(TypeError):
        TrustedSourceContext(None, trust_key)


def test_context_is_immutable():
    context = trusted_source_from_ingress_address("192.0.2.1")

    with pytest.raises(AttributeError):
        context.network = "v4:203.0.113.1"

    with pytest.raises(AttributeError):
        context.other = "value"

    with pytest.raises(AttributeError):
        del context.network

    assert context.network == "v4:192.0.2.1"


def test_context_cannot_be_pickled_or_copied():
    context = trusted_source_from_ingress_address("192.0.2.1")

    with pytest.raises(TypeError):
        pickle.dumps(context)

    with pytest.raises(TypeError):
        copy.copy(context)

    with pytest.raises(TypeError):
        copy.deepcopy(context)


def test_context_repr_hides_the_address():
    context = trusted_source_from_ingress_address("192.0.2.77")

    text = repr(context)
    assert "192.0.2.77" not in text
    assert "v4:" not in text
    assert "192.0.2" not in text


def test_ipv4_address_is_kept():
    context = trusted_source_from_ingress_address("192.0.2.10")
    assert context.network == "v4:192.0.2.10"


def test_ipv6_address_is_reduced_to_its_64_bit_network():
    context = trusted_source_from_ingress_address("2001:db8:1:2:3:4:5:6")
    assert context.network == "v6:2001:db8:1:2::/64"


def test_two_ipv6_addresses_of_one_slash_64_share_a_source():
    first = trusted_source_from_ingress_address("2001:db8:1:2::1")
    second = trusted_source_from_ingress_address("2001:db8:1:2:ffff::9")
    assert first.network == second.network


def test_ipv4_mapped_ipv6_address_becomes_ipv4():
    context = trusted_source_from_ingress_address("::ffff:192.0.2.10")
    assert context.network == "v4:192.0.2.10"


def test_ipv4_and_ipv6_sources_never_collide():
    ipv4 = trusted_source_from_ingress_address("192.0.2.10")
    ipv6 = trusted_source_from_ingress_address("2001:db8::10")
    assert ipv4.network != ipv6.network


@pytest.mark.parametrize(
    "address",
    [
        None,
        12345,
        b"192.0.2.1",
        ["192.0.2.1"],
        "",
        "not-an-address",
        "192.0.2",
        "192.0.2.256",
        " 192.0.2.1",
        "192.0.2.1 ",
        "192.0.2.1\n",
        "1.2.3.4, 5.6.7.8",
        "1.2.3.4,5.6.7.8",
        "192.0.2.1%eth0",
        "fe80::1%eth0",
        "x" * (rate_limit_source.MAX_ADDRESS_LENGTH + 1),
    ],
)
def test_unusable_address_becomes_the_shared_unknown_source(address):
    context = trusted_source_from_ingress_address(address)
    assert context.network == UNKNOWN_SOURCE


def test_all_unusable_addresses_share_one_source():
    first = trusted_source_from_ingress_address(None)
    second = trusted_source_from_ingress_address("garbage")
    third = trusted_source_from_ingress_address("1.2.3.4, 5.6.7.8")
    assert first.network == second.network == third.network == UNKNOWN_SOURCE


def test_forwarding_header_style_value_is_unknown():
    context = trusted_source_from_ingress_address("203.0.113.9, 10.0.0.1")
    assert context.network == UNKNOWN_SOURCE


def test_ingress_function_takes_exactly_one_address_and_no_headers():
    parameters = list(inspect.signature(trusted_source_from_ingress_address).parameters)

    assert parameters == ["address"]

    for name in parameters:
        lowered = name.lower()
        assert "header" not in lowered
        assert "forward" not in lowered
        assert "real_ip" not in lowered
