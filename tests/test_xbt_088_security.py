"""
XBT: where the unified sighash (0x21) meets SeedSigner 0.8.8's new change and input
checks (H1/M3 change derivation paths, change address window, output ownership
contradictions, segwit v0 mixed base paths).

A psbt that asks for 0x21 must be refused or warned exactly as upstream does it, in
either XBT mode: upstream's findings come first, and only a psbt that passes all of
them is signed 0x21 (XBT mode on) or refused for asking 0x21 (XBT mode off).

tests/test_xbt_mode_upstream_parser.py runs upstream's whole parser suite with XBT
mode on; these tests are the explicit, readable cases on top.
"""
import pytest
from embit import bip32, ec
from embit.psbt import PSBT

from seedsigner.helpers.unified_sighash import SIGHASH_UNIFIED_ALL, psbt_unified_sighash
from seedsigner.models.psbt_parser import (PSBTChangeDerivationPathError,
    PSBTOutputOwnershipContradictionError, PSBTParser,
    PSBTUnverifiableMixedInputBasePathsError)
from seedsigner.models.psbt_refusal import PSBTSighashModeError
from seedsigner.models.settings_definition import SettingsConstants

from psbt_testing_util import PSBTTestData, claim_seed_owns_key, create_output, repoint_change
import test_psbt_parser as upstream_tests  # (module import: keeps its Test* classes out of this module)
from test_psbt_parser import PSBTParserOwnershipTestBase


def _ask_for_0x21(psbt: PSBT) -> PSBT:
    """The coordinator names the unified sighash on every input (PSBT_IN_SIGHASH_TYPE)."""
    for inp in psbt.inputs:
        inp.sighash_type = SIGHASH_UNIFIED_ALL
    return psbt


class TestXbtChangeChecks(PSBTParserOwnershipTestBase):
    WALLETS = upstream_tests.TestPSBTParserChangeDerivationPathRules.WALLETS

    def _parse_mode(self, psbt: PSBT, xbt_mode: bool) -> PSBTParser:
        return PSBTParser(psbt, self.seed, network=SettingsConstants.REGTEST, xbt_mode=xbt_mode)


    @pytest.mark.parametrize("xbt_mode", [True, False])
    def test_0x21_change_at_a_path_the_wallet_does_not_use_is_refused(self, xbt_mode):
        """
        H1/M3: change paying our key at a derivation path the wallet never scans. A psbt
        asking for 0x21 is refused with upstream's PSBTChangeDerivationPathError in both
        modes (with XBT mode off, before the "turn on XBT mode" refusal).
        """
        for input_base64, change_hex in self.WALLETS:
            input_derivation_path = self._input_derivation_path(input_base64)
            base_path_levels = input_derivation_path.split("/")[:-2]

            # m/84h/1h/0h/7/1/0 style: an extra level under the input's base path
            foreign_path = "/".join(base_path_levels + ["7", "1", "0"])
            psbt = _ask_for_0x21(self._psbt_with_change(input_base64, change_hex))
            repoint_change(psbt, foreign_path)
            with pytest.raises(PSBTChangeDerivationPathError) as exc_info:
                self._parse_mode(psbt, xbt_mode)
            assert exc_info.value.derivation_path == bip32.parse_path(foreign_path)

            # Branch 2 of the input's own base path
            branch_2_path = self._sibling_path(input_derivation_path, branch=2, address_index=0)
            repoint_change(psbt, branch_2_path)
            with pytest.raises(PSBTChangeDerivationPathError):
                self._parse_mode(psbt, xbt_mode)


    def test_0x21_change_on_the_change_branch_is_signed_0x21(self):
        """
        The same psbts with their change on the wallet's change branch: verified change,
        and every signature this seed adds is 0x21 and valid for the unified message.
        """
        for input_base64, change_hex in self.WALLETS:
            input_derivation_path = self._input_derivation_path(input_base64)
            psbt = _ask_for_0x21(self._psbt_with_change(input_base64, change_hex))
            repoint_change(psbt, self._sibling_path(input_derivation_path, branch=1, address_index=0))

            psbt_parser = self._parse_mode(psbt, xbt_mode=True)
            assert psbt_parser.all_unified
            assert psbt_parser.num_change_outputs == 1
            assert PSBTParser.is_change_branch(psbt_parser.change_data[0]["verified_derivation_path"])

            before = PSBTParser.sig_count(psbt)
            psbt_parser.sign()
            trimmed = PSBTParser.trim(psbt)
            assert PSBTParser.sig_count(trimmed) > before

            for i, inp in enumerate(trimmed.inputs):
                assert inp.sighash_type == SIGHASH_UNIFIED_ALL
                if inp.final_scriptwitness is not None:
                    # Taproot key path: 64-byte schnorr signature + the hash type byte
                    (sig,) = inp.final_scriptwitness.items
                    assert len(sig) == 65 and sig[-1] == SIGHASH_UNIFIED_ALL
                    continue
                for public_key, sig in inp.partial_sigs.items():
                    assert sig[-1] == SIGHASH_UNIFIED_ALL
                    assert public_key.verify(ec.Signature.parse(sig[:-1]), psbt_unified_sighash(psbt, i))


    def test_0x21_psbt_with_xbt_mode_off_is_refused_only_after_upstream_checks_pass(self):
        input_base64, change_hex = self.WALLETS[0]
        input_derivation_path = self._input_derivation_path(input_base64)
        psbt = _ask_for_0x21(self._psbt_with_change(input_base64, change_hex))
        repoint_change(psbt, self._sibling_path(input_derivation_path, branch=1, address_index=0))
        with pytest.raises(PSBTSighashModeError, match="Turn on XBT mode"):
            self._parse_mode(psbt, xbt_mode=False)


    @pytest.mark.parametrize("xbt_mode", [True, False])
    def test_distant_change_warns_in_both_modes(self, xbt_mode):
        """Change far past the inputs' addresses gets upstream's warning, and still signs."""
        input_base64, change_hex = self.WALLETS[0]
        input_derivation_path = self._input_derivation_path(input_base64)
        psbt = self._psbt_with_change(input_base64, change_hex)
        if xbt_mode:
            psbt = _ask_for_0x21(psbt)
        distant_index = PSBTParser.CHANGE_ADDRESS_INDEX_WINDOW + 1_000
        repoint_change(psbt, self._sibling_path(input_derivation_path, branch=1, address_index=distant_index))

        psbt_parser = self._parse_mode(psbt, xbt_mode)
        assert PSBTParser.WARNING__CHANGE_ADDRESS_INDEX_BEYOND_WINDOW in psbt_parser.warnings
        psbt_parser.sign()
        sig = list(psbt.inputs[0].partial_sigs.values())[0]
        assert sig[-1] == (SIGHASH_UNIFIED_ALL if xbt_mode else 0x01)


    @pytest.mark.parametrize("xbt_mode", [True, False])
    def test_output_claiming_our_key_but_paying_another_is_refused(self, xbt_mode):
        """M1 (single sig form): the claim says ours, the script pays someone else."""
        input_base64, change_hex = self.WALLETS[0]
        psbt = self._psbt_with_change(input_base64, change_hex)
        if xbt_mode:
            psbt = _ask_for_0x21(psbt)
        recipient = create_output(PSBTTestData.SINGLE_SIG_NATIVE_SEGWIT_RECEIVE, 5_000)
        path = self._sibling_path(self._input_derivation_path(input_base64), branch=1, address_index=5)
        claim_seed_owns_key(recipient, path, self._root().derive(path).get_public_key())
        psbt.outputs.append(recipient)
        with pytest.raises(PSBTOutputOwnershipContradictionError):
            self._parse_mode(psbt, xbt_mode)


class TestXbtMixedBasePaths(PSBTParserOwnershipTestBase):
    def test_0x21_does_not_relax_the_segwit_v0_single_base_path_rule(self):
        """
        0x21 commits every input's amount and script, like taproot, but upstream's rule
        for single sig segwit v0 inputs at two base paths without previous transactions
        is kept as is in XBT mode.
        """
        helper = upstream_tests.TestPSBTParserInputBasePaths()
        for input_base64, change_hex in upstream_tests.TestPSBTParserInputBasePaths.SEGWIT_V0_SINGLE_SIG_WALLETS:
            first_base_path = "/".join(self._input_derivation_path(input_base64).split("/")[:-2])
            psbt = _ask_for_0x21(self._psbt_with_change(input_base64, change_hex))
            helper._add_own_input(psbt, f"{first_base_path}/7/0/2")
            _ask_for_0x21(psbt)
            repoint_change(psbt, f"{first_base_path}/1/0")
            with pytest.raises(PSBTUnverifiableMixedInputBasePathsError):
                PSBTParser(psbt, self.seed, network=SettingsConstants.REGTEST, xbt_mode=True)
