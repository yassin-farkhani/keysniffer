"""Fake secrets for tests.

They are assembled at runtime from pieces, so the literal token never
appears in the source code. That keeps GitHub push protection (and
Keysniffer itself) from flagging this repository. None of them are real.
"""

AWS_KEY = "AKIA" + "IOSFODNN7" + "EXAMPLE"  # AWS's own documentation example
GITHUB_TOKEN = "ghp" + "_" + "K3ysn1ff3rT3st" + "0" * 22
SLACK_TOKEN = "xox" + "b-" + "1234567890-" + "abcdefghijklmnop"
STRIPE_KEY = "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
GOOGLE_KEY = "AI" + "za" + "SyD-k3ysn1ff3r-t3st-k3y-00000000000"
GITLAB_TOKEN = "glpat" + "-" + "K3ysn1ff3rT3st" + "0" * 6
NPM_TOKEN = "npm" + "_" + "K3ysn1ff3rT3st" + "0" * 22
PYPI_TOKEN = "pypi" + "-AgEIcHlwaS5vcmc" + "K3ysn1ff3rT3st" + "0" * 40
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"