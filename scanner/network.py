"""Observation data supplied to the offline scanner."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from scanner.https import HttpsOutcome


@dataclass(frozen=True, slots=True)
class Observation:
    """Saved metadata for one site, with unrecorded fields represented by None.

    The first plain HTTP response, header response scheme, and TLS details
    each carry their own evidence. A definitive HTTPS outcome and an explicit
    certificate result must agree because both describe certificate verification.
    """

    checked_at: datetime
    https_outcome: HttpsOutcome
    http_status: int | None = None
    redirect_scheme: Literal["http", "https"] | None = None
    redirect_same_host: bool | None = None
    response_scheme: Literal["http", "https"] | None = None
    headers: tuple[tuple[str, str], ...] | None = None
    tls_verified: bool | None = None
    certificate_expires_at: datetime | None = None
    tls_version: str | None = None
    cipher: str | None = None

    def __post_init__(self) -> None:
        if self.tls_verified is None:
            return
        verification = self.https_outcome.certificate_verified
        if verification is not None and verification != self.tls_verified:
            raise ValueError("The HTTPS and certificate outcomes conflict.")
