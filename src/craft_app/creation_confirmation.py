"""Boundary for a trusted verifier of user creation factors."""

from dataclasses import dataclass
from typing import NamedTuple


class UserCreationBinding(NamedTuple):
    issuer: str
    actor: str
    session: str
    action: str
    scope: str
    factor: str


@dataclass(frozen=True)
class UserCreationChallenge:
    binding: UserCreationBinding
    nonce: str
    expires_at: float


@dataclass(frozen=True)
class VerifiedFactorEvent:
    """A verifier's successful check of the exact challenge and enrolled factor.

    The sequence must identify a fresh event in a strictly increasing sequence
    for that factor. Expiry uses the authority clock. Only the trusted verifier
    may supply this result. A browser supplies the factor response separately.
    """

    challenge: UserCreationChallenge
    sequence: int
    expires_at: float
