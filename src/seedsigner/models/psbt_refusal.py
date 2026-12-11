"""
Reasons the XBT version refuses to sign a PSBT, raised while it is parsed and shown
to the user instead of the transaction (see views.psbt_views.PSBTRefusedView).

Upstream's own refusals (PSBTVerificationError and its subclasses in
models.psbt_parser, including the input amount checks of upstream PR #995) keep
their own views; only the XBT-specific ones live here.

`dire` picks the screen: True for what looks like an attack (red, "Suspicious
Transaction"), False for a PSBT that is merely not signable as it stands
(yellow).
"""


class PSBTRefusal(Exception):
    dire = True


class PSBTSighashModeError(PSBTRefusal):
    """The PSBT asks for a sighash the current XBT mode does not sign."""
    dire = False
