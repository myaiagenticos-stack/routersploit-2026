"""Wordlist paths (2026: importlib.resources, pkg_resources removed)."""
from importlib import resources


def _path(name):
    return "file://" + str(resources.files(__package__).joinpath(name))


defaults = _path("defaults.txt")
passwords = _path("passwords.txt")
usernames = _path("usernames.txt")
snmp = _path("snmp.txt")
