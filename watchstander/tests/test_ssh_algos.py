"""Guard for the SW1-only `paramiko>=4,<5` pin.

SW1 (IOS 15.0(2)SE10a) needs legacy SSH: OpenSSH on mon1 needed +diffie-hellman-group14-sha1,
+ssh-rsa and +aes256-cbc to connect. paramiko 5.x removed the first two. If this test fails after
an upgrade, the sensor can no longer reach SW1: do not loosen the pin without a SW1 plan.
See docs/decisions/0001-pin-paramiko-4.md.
"""

from __future__ import annotations

import paramiko
from paramiko import Transport

SW1_KEX = "diffie-hellman-group14-sha1"
SW1_HOSTKEY = "ssh-rsa"
SW1_CIPHER = "aes256-cbc"


def test_paramiko_major_version_is_4():
    assert paramiko.__version__.split(".")[0] == "4"


def test_sw1_legacy_algorithms_are_implemented_and_offered():
    assert SW1_KEX in Transport._kex_info and SW1_KEX in Transport._preferred_kex
    assert SW1_HOSTKEY in Transport._key_info and SW1_HOSTKEY in Transport._preferred_keys
    assert SW1_CIPHER in Transport._cipher_info and SW1_CIPHER in Transport._preferred_ciphers
