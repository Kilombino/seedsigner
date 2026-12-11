"""
XBT: upstream's whole psbt parser suite (tests/test_psbt_parser.py, SeedSigner 0.8.8)
again with XBT mode ON, so every input is planned for the unified sighash 0x21.

Upstream's 0.8.8 security fixes (change derivation paths H1/M3, multisig change
M1/M2/M3, input amounts M4, OP_RETURN burns M5, input scripts and claims) must refuse
or warn exactly as they do with XBT mode off; test_psbt_parser.py itself covers off.

The only expected difference: a legacy p2pkh/p2sh input signed 0x21 does not need its
previous transaction, since 0x21 commits the amount of every input (see
PSBTParser._verify_input_amounts_and_scripts). That upstream test is listed in
XBT_MODE_DIFFERS; test_xbt_fidelity_bond.py checks the XBT behaviour (signed 0x21 with
XBT mode on, refused with it off).
"""
import pytest

from seedsigner.models.psbt_parser import PSBTParser
from seedsigner.models.settings_definition import SettingsConstants

from test_psbt_parser import *  # noqa: F401,F403  (re-collects upstream's tests in this module)


XBT_MODE_DIFFERS = {"test_legacy_input_without_non_witness_utxo_raises"}


@pytest.fixture(autouse=True)
def _xbt_mode_on(monkeypatch, request):
    if request.node.originalname in XBT_MODE_DIFFERS:
        pytest.skip("XBT mode accepts this input: 0x21 commits every input amount")
    original_init = PSBTParser.__init__

    def init(self, p, seed, network=SettingsConstants.MAINNET, xbt_mode=True):
        original_init(self, p, seed, network=network, xbt_mode=True)

    monkeypatch.setattr(PSBTParser, "__init__", init)
