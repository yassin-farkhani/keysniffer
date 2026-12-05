from keysniffer.models import mask_secret


def test_long_secret_keeps_first_and_last_four():
    assert mask_secret("ABCDEFGHIJKLMNOP") == "ABCD********MNOP"


def test_mask_keeps_length():
    secret = "x" * 40
    assert len(mask_secret(secret)) == 40


def test_short_secret_keeps_only_two_characters():
    assert mask_secret("hunter2") == "hu*****"


def test_tiny_secret_is_fully_hidden():
    assert mask_secret("ab") == "**"
