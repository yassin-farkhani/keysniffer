import pytest

from keysniffer.entropy import shannon_entropy
from tests import fakes


@pytest.mark.parametrize("value, expected", [
    ("", 0.0),
    ("aaaa", 0.0),
    ("abab", 1.0),
    ("abcd", 2.0),
    ("0123456789abcdef", 4.0),
])
def test_known_values(value, expected):
    assert shannon_entropy(value) == pytest.approx(expected)


def test_order_does_not_matter():
    assert shannon_entropy("aabbcc") == pytest.approx(shannon_entropy("abcabc"))


def test_random_token_scores_higher_than_words():
    assert shannon_entropy(fakes.STRIPE_KEY) > shannon_entropy("password_reset_link")
