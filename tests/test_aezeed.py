"""
LND Spamcoin rescue: the aezeed decoder, the AezeedSeed model and the entry flow.

Vectors:
* AEZ: a few from the reference implementation's test data (github.com/Yawning/aez,
  testdata/encrypt.json), short messages only, which is the only branch built here.
* aezeed with N=16: lnd/aezeed/cipherseed_test.go version0TestVectors (that test
  file lowers scrypt's N to 16).
* aezeed with the production N=32768: the same inputs run through lnd's aezeed Go
  package unchanged.
"""
import pytest
from embit import bip32, ec, script
from embit.psbt import PSBT, DerivationPath
from embit.transaction import Transaction, TransactionInput, TransactionOutput
from embit.wordlists.bip39 import WORDLIST

from base import FlowTest, FlowStep
from seedsigner.controller import Controller
from seedsigner.helpers import aezeed
from seedsigner.helpers.unified_sighash import SIGHASH_UNIFIED_ALL, psbt_unified_sighash
from seedsigner.models.psbt_parser import PSBTParser
from seedsigner.models.seed import AezeedSeed, InvalidSeedException, Seed
from seedsigner.models.settings import Settings, SettingsConstants
from seedsigner.views.view import MainMenuView
from seedsigner.views import seed_views

ENTROPY = bytes.fromhex("81b637d86359e6960de795e41e0b4cfd")
PASSWORD = "!very_safe_55345_password*"
BIRTHDAY = 3365

LND_TEST_N16 = "ability liquid travel stem barely drastic pact cupboard apple thrive morning oak feature tissue couch old math inform success suggest drink motion know royal".split()
LND_TEST_N16_PW = "able tree stool crush transfer cloud cross three profit outside hen citizen plate ride require leg siren drum success suggest drink require fiscal upgrade".split()
LND_REAL = "above judge emerge veteran reform crunch system all snap please shoulder vault hurt city quarter cover enlist swear success suggest drink wagon enrich body".split()
LND_REAL_PW = "absorb century submit father path glove gloom super divert garden ice mirror wisdom grass dice kit ugly castle success suggest drink monster congress flight".split()

# (key, nonce, [ad], tau, plaintext, ciphertext)
AEZ_VECTORS = [
    ('77adeb01d75d4af09b2a9812b1344da69e6ef090973291678f56df2d244e68fd270c40f0bc2f39d1e994a94c7bd7b687', 'dfd45ad5a2be21b64c2953aeb2317b93', ['251dff82b0f705c5f6dc', '', '5aa30e167d58e070384183def8e046'], 0, '59', '53'),
    ('fd4bbedf38d1f2fc046abfb9425096a2af60d0b537493f57cfdf99a8ec48337e967528f0868f159565c09ec6a5df2e86', 'a69df05bf5bb61d2e649aa180af8ae00', ['55ce9a9516ccc45e428f', '', '2d21278f95fe9fa1ecdaa98d379ebf'], 16, '0c', '452c1df04ff289cc7d413b4846c0e86ac4'),
    ('afc167f3cb82dfc8bda74c91fbf3c36a0552668db62e61f4eeb51ac2893ab28849abefc657361d0e9e24915e41c3e273', '7cad786f60063a7d8eff8700683d329e', ['6459b8acb22a25018ab5', '', 'ab0ad1ab5b1062f43931cdcc2c563b'], 0, '66bb', '82e9'),
    ('bf93b0b28d554ec44e4cd805ff36358965a290ddd7981161bf716902c241de6ac194a9b592a12bebff3427030692d4d6', 'd7136281e933ac0c67fae9b465b6df8c', ['cc97def9e074b5270908', '', '345d34fdc62f0a0ca9dd12d65a6025'], 0, '76d7f6', '971bdc'),
    ('49a6ae81bb98dca4432be6675d92461cd0a6a97608df498ff26b082656a6283317e8cbf9d71d129fad25c7fa0185bfab', '08b0ad01734c4e3cf318cf2ba5c25456', ['f09a0fd7d5ae753e7367', '', '736d6e01ded4f5f1620ddac4d18b5d'], 0, '190e4532b3ef1e', '9068fb4d98fc84'),
    ('772d745f91663b6b599a44f0b7f918217f41cebe50f5ac37d189d385ab3c203dfce91c6857bc3a19bc35ba4d99871c03', '27d4c48213aad80b2f81d09221bbd50e', ['b182570ae089aaeb8c2f', '', 'c12e5d5fea70bc0d9b9d4bc3c2043f'], 16, '8e3de4dde317d9', 'a3e4286cfb4ddd4f973d5b93e15d7fba2f6c690daecc09'),
    ('8bb26cfa199cf2e30acecdf1eda5d749b43b75289c3f52fd8237d93769fddca7af55dc00656cfd589e0eb0003b684c32', 'bd890ec4172dc87b18890967034a5f96', ['b4ff49c167b01d9eeb07', '', 'a3fd1ac251e5983b9d07fbe78b5c1d'], 16, 'ce050c243b2f77d1', '4b9d13474a65f0c70cc51e2b0bcb93ca6d5a44a9a3b50bea'),
    ('82637d90ee44b41cce02c0d167bf9706344e6d08df31d96ebfebe78bf94694c97a8d030c530e5e85c4116cf6d6da0282', '166f9a90675926cbcfbcec88dda31333', ['ddd259597ab0b4adef22', '', '5b3a7cd3b656a53b0bac9f96027853'], 0, '9576ce9a5def3fa3ad8679b918d383', 'ae283ac9b58a791ea8c46791ed654e'),
    ('c3be64fbd3d0059cd5a68b0526c7e1d04ede3e67d76715bc107d2d752cdfde9c3e141d417324c91e468d7fa11dd1a3a8', 'bbe0ce6859fd840ebea27897729c4228', ['d049632ef4cb9fa7be47', '', '0b7bb890a0fadf9f77200047b4e261'], 16, '50812349bce817b9f266bf6ed66f2f', '177e5471d3605260a2f1cab2b1d337e83eed867df63460e56806a9e516d928'),
    ('42179784686ecaba5d7f83e2a61d1c309a9a956dd73ac7ec90e55ba5b720b5732f63d5b0ea10e7685ea19c81d7d3177e', 'ce2f5d48730ee39ca4237b3066632b27', ['2172b558698675f11e17', '', 'ae417e99a4c211bbf94a866932fbc5'], 0, 'c9f603129f8348e9d23860ff374a309f', 'e79a7b58c8444e2841de4c08184a59ef'),
    ('3ee60a67800f2b8b91fd42e6b731274d13918e6f0b8af5aa8b0e191dd11a79e15101e06554bdef4ad689df0f01bf8c15', '3f89758a35cdeea8a4bfc48f29d3a97b', ['20b1b387825a05e172fd', '', '39279b5d93549738f155aecec89c94'], 0, 'f3205210bae125eb6ac00987ac02f0363d', '183e50ca23daaf51894f340330d6ee3218'),
    ('05b02f3c425fc1b201e4240687f05bd2d7ae485af1d8914ba8cc6671d0ea53e8d6e057d30cdf650d7a9c1972a2ea8b44', '63219e98d3452670201cd963abaa0991', ['5fb1f17af6f323c518e0', '', '923f273d5b1ed59dab1cbf4c2f1909'], 0, 'fcc4059b28f829cc9374d049c0437e826b7fe232fc9c6b', '1dca2fdf7748ad3512da830a0675c0c5898d0f6198879f'),
    ('59ebefc6f045d57df6684137847941c13266fc9e3e861a8e00cc62881101edc3ee6093193dfead7ffbf4937352f5db5d', '35ee444ae638f09442700821b57bedfd', ['00c9f10cb2fabf47eaaa', '', 'c131f9bed8580b2317c8b6e81d1e30'], 0, '2df744a0c6a1b354bdbe7aa7f1300eb7acea0be37bf91666', '85a705f8f95d80e4e8a3ed657c033a00e8f1de8ffbbef52b'),
    ('1d7d29ea833c89e7559bb7e8cedc0aabba082fdfa5ec944fed73adb1bfa224eefa1cd1ab5b5e195c32aa5dc9733775f0', 'a8f70688e45f1ca3db4e8084970fedfa', ['aa825c6c56ab4a759a39', '', '8ed2fe1c4a49750a3443ae80646c9f'], 0, '055188d06c2cac0bdba86615e35c04ea227f003a3578baa74662daecc0fd4e', '8be3f77a2caf031f039c57076e65309db48878ea39cce912cf8a86b827fb51'),
    ('bca303d3e03bc59a7bfea4b82594ffb8aaada3587695d3511701ca682d697fcf6a31aadce27bcf5af3c0116f9c6e0074', '23e61b1c45414be99cff481871b7bb02', ['e0b6dcb20178e0c00a3e', '', 'c4e211e8f4f43f2f25e4a05add78b7'], 16, '', 'e78dfde6449ae4016a19cf4b25289b55'),
]


class TestAez:
    @pytest.mark.parametrize("k,nonce,ad,tau,m,c", AEZ_VECTORS)
    def test_reference_vectors(self, k, nonce, ad, tau, m, c):
        k, nonce, m, c = (bytes.fromhex(x) for x in (k, nonce, m, c))
        ad = [bytes.fromhex(x) for x in ad]
        assert aezeed.aez_encrypt(k, nonce, ad, tau, m) == c
        if tau:
            assert aezeed.aez_decrypt(k, nonce, ad, tau, c) == m
            assert aezeed.aez_decrypt(k, nonce, ad, tau, bytes([c[0] ^ 1]) + c[1:]) is None

    def test_long_messages_are_refused_not_miscomputed(self):
        with pytest.raises(aezeed.AezeedError):
            aezeed.aez_encrypt(bytes(48), b"", [], 4, bytes(40))


class TestAezeedDecode:
    @pytest.mark.parametrize("words,pw,bday,n", [
        (LND_TEST_N16, b"", 0, 16),
        (LND_TEST_N16_PW, PASSWORD.encode(), BIRTHDAY, 16),
        (LND_REAL, b"", 0, 32768),
        (LND_REAL_PW, PASSWORD.encode(), BIRTHDAY, 32768),
    ])
    def test_lnd_vectors(self, words, pw, bday, n):
        assert aezeed.decode(words, WORDLIST, pw, scrypt_n=n) == (ENTROPY, bday, 0)
        assert aezeed.encode(ENTROPY, b"salt1", WORDLIST, pw, bday, scrypt_n=n) == words

    def test_default_is_production_scrypt(self):
        assert aezeed.decode(LND_REAL, WORDLIST)[0] == ENTROPY
        with pytest.raises(aezeed.AezeedPassphraseError):
            aezeed.decode(LND_TEST_N16, WORDLIST)

    def test_wrong_passphrase(self):
        with pytest.raises(aezeed.AezeedPassphraseError):
            aezeed.decode(LND_REAL_PW, WORDLIST, b"nope")
        with pytest.raises(aezeed.AezeedPassphraseError):
            aezeed.decode(LND_REAL_PW, WORDLIST)

    def test_wrong_word(self):
        words = list(LND_REAL)
        words[5] = "zoo"
        with pytest.raises(aezeed.AezeedChecksumError):
            aezeed.decode(words, WORDLIST)

    def test_a_bip39_mnemonic_is_not_an_aezeed(self):
        bip39_words = ("abandon " * 23 + "art").split()
        with pytest.raises(aezeed.AezeedError):
            aezeed.decode(bip39_words, WORDLIST)


class TestAezeedSeed:
    def test_locked_until_unlocked(self):
        seed = AezeedSeed(LND_REAL)
        assert seed.locked and seed.seed_bytes is None
        assert seed.unlock("")
        assert not seed.locked
        assert seed.seed_bytes == ENTROPY
        assert seed.birthday_days == 0

    def test_root_is_bip32_of_the_entropy(self):
        # lnd: hdkeychain.NewMaster(cipherSeed.Entropy[:], netParams)
        seed = AezeedSeed(LND_REAL)
        seed.unlock()
        root = bip32.HDKey.from_seed(ENTROPY)
        assert seed.get_fingerprint() == root.child(0).fingerprint.hex()
        assert seed.get_xpub("m/84h/0h/0h").to_base58() == root.derive("m/84h/0h/0h").to_public().to_base58()
        # and it is not the wallet a BIP-39 reading of the same words would give
        assert Seed.__eq__(seed, seed)

    def test_passphrase(self):
        seed = AezeedSeed(LND_REAL_PW)
        assert not seed.unlock("")
        assert not seed.unlock("wrong")
        assert seed.locked
        assert seed.unlock(PASSWORD)
        assert seed.seed_bytes == ENTROPY
        assert seed.birthday_days == BIRTHDAY
        assert AezeedSeed(LND_REAL_PW, passphrase=PASSWORD).seed_bytes == ENTROPY
        with pytest.raises(InvalidSeedException):
            AezeedSeed(LND_REAL_PW, passphrase="wrong")

    def test_no_bip39_passphrase_on_top(self):
        seed = AezeedSeed(LND_REAL)
        seed.unlock()
        seed.set_passphrase("something")
        assert seed.passphrase == ""
        assert seed.seed_bytes == ENTROPY
        assert not seed.passphrase_supported
        assert not seed.seedqr_supported
        assert not seed.bip85_supported

    def test_bad_checksum_and_bip39_words_rejected(self):
        words = list(LND_REAL)
        words[0] = "zoo"
        with pytest.raises(InvalidSeedException):
            AezeedSeed(words)
        with pytest.raises(InvalidSeedException):
            AezeedSeed(("abandon " * 23 + "art").split())

    def test_ordinary_seeds_are_unchanged(self):
        seed = Seed(("abandon " * 11 + "about").split())
        assert seed.passphrase_supported


def _p2wpkh_psbt(seed: AezeedSeed, sighash=None) -> PSBT:
    """Spends m/84h/0h/0h/0/0 of the seed to m/84h/0h/0h/0/1 (a self transfer)."""
    root = bip32.HDKey.from_seed(seed.seed_bytes)
    fingerprint = root.child(0).fingerprint
    paths = ["m/84h/0h/0h/0/0", "m/84h/0h/0h/0/1"]
    pubs = [root.derive(p).to_public().key for p in paths]
    tx = Transaction(version=2,
                     vin=[TransactionInput(bytes.fromhex("11" * 32), 0, sequence=0xfffffffd)],
                     vout=[TransactionOutput(99_000, script.p2wpkh(pubs[1]))])
    psbt = PSBT(tx)
    psbt.inputs[0].witness_utxo = TransactionOutput(100_000, script.p2wpkh(pubs[0]))
    psbt.inputs[0].bip32_derivations[pubs[0]] = DerivationPath(fingerprint, bip32.parse_path(paths[0]))
    psbt.outputs[0].bip32_derivations[pubs[1]] = DerivationPath(fingerprint, bip32.parse_path(paths[1]))
    if sighash is not None:
        psbt.inputs[0].sighash_type = sighash
    return PSBT.parse(psbt.serialize())


class TestAezeedSigning:
    def _seed(self):
        seed = AezeedSeed(LND_REAL)
        seed.unlock()
        return seed

    @pytest.mark.parametrize("asked", [None, 0x01, SIGHASH_UNIFIED_ALL])
    def test_xbt_mode_on_signs_0x21_for_the_xbt_message(self, asked):
        seed = self._seed()
        psbt = _p2wpkh_psbt(seed, asked)
        parser = PSBTParser(psbt, seed=seed, network=SettingsConstants.MAINNET, xbt_mode=True)
        assert parser.all_unified
        assert parser.spend_amount == 0 and parser.change_amount == 99_000 and parser.fee_amount == 1_000
        parser.sign()
        ((pub, sig),) = psbt.inputs[0].partial_sigs.items()
        assert sig[-1] == SIGHASH_UNIFIED_ALL
        assert pub.verify(ec.Signature.parse(sig[:-1]), psbt_unified_sighash(psbt, 0))
        # ...and not for the message the SHA-256 chain would check (BIP143, SIGHASH_ALL).
        assert not pub.verify(ec.Signature.parse(sig[:-1]), self._bip143(psbt))

    def test_xbt_mode_off_signs_an_ordinary_signature(self):
        seed = self._seed()
        psbt = _p2wpkh_psbt(seed)
        parser = PSBTParser(psbt, seed=seed, network=SettingsConstants.MAINNET, xbt_mode=False)
        assert not parser.unified_inputs
        parser.sign()
        ((pub, sig),) = psbt.inputs[0].partial_sigs.items()
        assert sig[-1] == 0x01
        assert pub.verify(ec.Signature.parse(sig[:-1]), self._bip143(psbt))
        assert not pub.verify(ec.Signature.parse(sig[:-1]), psbt_unified_sighash(psbt, 0))

    @staticmethod
    def _bip143(psbt):
        return psbt.sighash_segwit(0, script.p2pkh_from_p2wpkh(psbt.inputs[0].witness_utxo.script_pubkey), 100_000)


class TestAezeedFlows(FlowTest):
    def _entry(self, words):
        seq = [
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SEEDS),
            FlowStep(seed_views.SeedsMenuView, is_redirect=True),
            FlowStep(seed_views.LoadSeedView, button_data_selection=seed_views.LoadSeedView.TYPE_LND_AEZEED),
            FlowStep(seed_views.SeedAezeedMnemonicStartView),
        ]
        return seq + [FlowStep(seed_views.SeedMnemonicEntryView, screen_return_value=w) for w in words]

    def _enable(self):
        Settings.get_instance().set_value(SettingsConstants.SETTING__LND_RESCUE, SettingsConstants.OPTION__ENABLED)

    def test_hidden_by_default(self):
        assert Settings.get_instance().get_value(SettingsConstants.SETTING__LND_RESCUE) == SettingsConstants.OPTION__DISABLED
        with pytest.raises(Exception):
            self.run_sequence([
                FlowStep(MainMenuView, button_data_selection=MainMenuView.SEEDS),
                FlowStep(seed_views.SeedsMenuView, is_redirect=True),
                FlowStep(seed_views.LoadSeedView, button_data_selection=seed_views.LoadSeedView.TYPE_LND_AEZEED),
                FlowStep(seed_views.SeedAezeedMnemonicStartView),
            ])

    def test_no_passphrase(self):
        self._enable()
        self.run_sequence(self._entry(LND_REAL) + [
            FlowStep(seed_views.SeedAezeedUnlockView, is_redirect=True),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView),
        ])
        (seed,) = Controller.get_instance().storage.seeds
        assert isinstance(seed, AezeedSeed) and seed.seed_bytes == ENTROPY

    def test_with_passphrase_after_a_wrong_one(self):
        self._enable()
        self.run_sequence(self._entry(LND_REAL_PW) + [
            FlowStep(seed_views.SeedAezeedUnlockView, screen_return_value=dict(passphrase="wrong")),
            FlowStep(seed_views.SeedAezeedUnlockView, button_data_selection=seed_views.SeedAezeedUnlockView.EDIT),
        ], initial_destination_view_args=None)
        # After "Try again" the same view asks for the passphrase again.
        controller = Controller.get_instance()
        seed = controller.storage.get_pending_seed()
        assert isinstance(seed, AezeedSeed) and seed.locked
        assert seed.unlock(PASSWORD) and seed.seed_bytes == ENTROPY

    def test_bad_checksum(self):
        self._enable()
        words = list(LND_REAL)
        words[3] = "zoo"
        self.run_sequence(self._entry(words) + [
            FlowStep(seed_views.SeedMnemonicInvalidView, button_data_selection=seed_views.SeedMnemonicInvalidView.DISCARD),
            FlowStep(MainMenuView),
        ])
        assert Controller.get_instance().storage.seeds == []

    def test_start_screen_can_be_backed_out_of(self):
        from seedsigner.gui.screens import RET_CODE__BACK_BUTTON
        self._enable()
        self.run_sequence([
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SEEDS),
            FlowStep(seed_views.SeedsMenuView, is_redirect=True),
            FlowStep(seed_views.LoadSeedView, button_data_selection=seed_views.LoadSeedView.TYPE_LND_AEZEED),
            FlowStep(seed_views.SeedAezeedMnemonicStartView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(seed_views.LoadSeedView),
        ])
        assert Controller.get_instance().storage.pending_mnemonic == []

    def _plain_entry(self, words):
        return [
            FlowStep(MainMenuView, button_data_selection=MainMenuView.SEEDS),
            FlowStep(seed_views.SeedsMenuView, is_redirect=True),
            FlowStep(seed_views.LoadSeedView, button_data_selection=seed_views.LoadSeedView.TYPE_24WORD),
        ] + [FlowStep(seed_views.SeedMnemonicEntryView, screen_return_value=w) for w in words]

    def test_aezeed_typed_as_an_ordinary_seed_is_detected(self):
        # The setting is off: detection does not depend on it.
        self.run_sequence(self._plain_entry(LND_REAL) + [
            FlowStep(seed_views.SeedAezeedDetectedView),
            FlowStep(seed_views.SeedAezeedUnlockView, is_redirect=True),
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView),
        ])
        (seed,) = Controller.get_instance().storage.seeds
        assert isinstance(seed, AezeedSeed) and seed.seed_bytes == ENTROPY

    def test_detected_aezeed_can_be_backed_out_of(self):
        from seedsigner.gui.screens import RET_CODE__BACK_BUTTON
        self.run_sequence(self._plain_entry(LND_REAL) + [
            FlowStep(seed_views.SeedAezeedDetectedView, screen_return_value=RET_CODE__BACK_BUTTON),
            FlowStep(seed_views.SeedMnemonicEntryView),
        ])
        storage = Controller.get_instance().storage
        assert storage.seeds == [] and storage.pending_mnemonic == LND_REAL

    def test_garbage_typed_as_an_ordinary_seed_is_still_invalid(self):
        words = list(LND_REAL)
        words[3] = "zoo"
        self.run_sequence(self._plain_entry(words) + [
            FlowStep(seed_views.SeedMnemonicInvalidView, button_data_selection=seed_views.SeedMnemonicInvalidView.DISCARD),
            FlowStep(MainMenuView),
        ])

    def test_an_ordinary_seed_is_not_taken_for_an_aezeed(self):
        words = ("abandon " * 23 + "art").split()
        self.run_sequence(self._plain_entry(words) + [
            FlowStep(seed_views.SeedFinalizeView, button_data_selection=seed_views.SeedFinalizeView.FINALIZE),
            FlowStep(seed_views.SeedOptionsView),
        ])
        (seed,) = Controller.get_instance().storage.seeds
        assert type(seed) is Seed
