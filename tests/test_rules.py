import pytest

from keysniffer.rules import RuleError, load_rules, parse_rules


def test_default_rules_load_and_have_unique_ids():
    rules = load_rules()
    ids = [rule.id for rule in rules]
    assert ids
    assert len(ids) == len(set(ids))


def test_custom_rule_is_parsed():
    rules = parse_rules('''
        [[rules]]
        id = "internal-token"
        description = "Company internal token"
        severity = "HIGH"
        regex = 'itk_([0-9a-f]{32})'
        secret_group = 1
        keywords = ["ITK_"]
    ''')
    assert rules[0].id == "internal-token"
    assert rules[0].severity == "high"
    assert rules[0].keywords == ("itk_",)


@pytest.mark.parametrize("body, message", [
    ('id = "x"\ndescription = "x"\nseverity = "high"', "missing"),
    ('id = "x"\ndescription = "x"\nseverity = "huge"\nregex = "a"', "severity"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "("', "invalid regex"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nsecret_group = 2', "secret_group"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nentropy = -1', "entropy"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nallowlist = "b"', "list"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nallowlist = ["("]', "allowlist"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nremediation = "b"', "remediation"),
    ('id = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\nremediation = [1]', "remediation"),
])
def test_invalid_rules_are_rejected(body, message):
    with pytest.raises(RuleError, match=message):
        parse_rules("[[rules]]\n" + body)


def test_duplicate_ids_are_rejected():
    rule = '[[rules]]\nid = "x"\ndescription = "x"\nseverity = "low"\nregex = "a"\n'
    with pytest.raises(RuleError, match="duplicate"):
        parse_rules(rule * 2)


def test_entropy_threshold_filters_low_entropy_matches():
    [rule] = parse_rules(
        '[[rules]]\nid = "x"\ndescription = "x"\nseverity = "low"\n'
        'regex = "[a-z0-9]+"\nentropy = 3.0\n'
    )
    assert rule.accepts("k3ysn1ff3rx7q")
    assert not rule.accepts("aaaaaaaaaaaa")


def test_allowlist_skips_matching_secrets():
    [rule] = parse_rules(
        '[[rules]]\nid = "x"\ndescription = "x"\nseverity = "low"\n'
        'regex = "[a-z0-9]+"\nallowlist = ["^test"]\n'
    )
    assert rule.accepts("prod1234")
    assert not rule.accepts("test1234")
