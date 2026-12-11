"""UAE financial and domain verification rules.

* IBAN: ISO 13616 structure and MOD-97 checksum, UAE layout
  ``AE`` + 2 check digits + 3-digit bank identifier + 16-digit account (23 characters).
* TRN: 15-digit VAT Tax Registration Number beginning ``100``. The FTA publishes no
  checksum, so only the format is validated; authenticity needs the FTA lookup service.
* Domains: lookalike / spoof detection against a supplier's saved domain using
  Levenshtein distance after homoglyph normalisation.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Reference mapping of CBUAE bank identifiers (IBAN positions 5-7).
# Confirm against the current Central Bank of the UAE publication before go-live:
# an unknown code is reported as a warning, never silently accepted as known.
UAE_BANK_CODES: dict[str, str] = {
    "023": "Commercial Bank of Dubai",
    "024": "Dubai Islamic Bank",
    "026": "Emirates NBD",
    "030": "Abu Dhabi Commercial Bank (ADCB)",
    "033": "Mashreq",
    "034": "Emirates Islamic",
    "035": "First Abu Dhabi Bank (FAB)",
    "040": "RAKBANK",
    "050": "Abu Dhabi Islamic Bank (ADIB)",
}

FREE_MAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
    "icloud.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "yandex.com", "mail.com",
}

_IBAN_CLEAN = re.compile(r"[\s-]+")


@dataclass
class IbanResult:
    input: str
    iban: str
    valid: bool
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    bank_code: str | None = None
    bank_name: str | None = None
    account: str | None = None

    @property
    def masked(self) -> str:
        return mask_iban(self.iban) if self.iban else ""

    def as_dict(self) -> dict:
        return {
            "iban": self.iban, "masked": self.masked, "valid": self.valid, "errors": self.errors,
            "warnings": self.warnings, "bank_code": self.bank_code, "bank_name": self.bank_name,
        }


def normalise_iban(value: str) -> str:
    return _IBAN_CLEAN.sub("", str(value or "")).upper()


def mod97(iban: str) -> int:
    """ISO 13616 / ISO 7064 MOD 97-10 remainder of a normalised IBAN."""
    rearranged = iban[4:] + iban[:4]
    remainder = 0
    for ch in rearranged:
        if ch.isdigit():
            digits = ch
        elif "A" <= ch <= "Z":
            digits = str(ord(ch) - 55)
        else:
            raise ValueError("IBAN contains an invalid character")
        for d in digits:
            remainder = (remainder * 10 + int(d)) % 97
    return remainder


def iban_check_digits(country: str, bban: str) -> str:
    """Compute the two check digits for a country code and BBAN (used for test data)."""
    remainder = mod97(country + "00" + bban)
    return f"{98 - remainder:02d}"


def validate_uae_iban(value: str) -> IbanResult:
    iban = normalise_iban(value)
    result = IbanResult(input=str(value or ""), iban=iban, valid=False)
    if not iban:
        result.errors.append("Enter an IBAN.")
        return result
    if not re.fullmatch(r"[A-Z0-9]+", iban):
        result.errors.append("An IBAN may contain only letters and digits.")
        return result
    if not iban.startswith("AE"):
        result.errors.append("A UAE IBAN starts with the country code AE.")
        return result
    if len(iban) != 23:
        result.errors.append(f"A UAE IBAN has 23 characters; this one has {len(iban)}.")
        return result
    if not iban[2:].isdigit():
        result.errors.append("After AE, a UAE IBAN contains digits only.")
        return result
    if mod97(iban) != 1:
        result.errors.append("Checksum failed (ISO 13616 MOD-97): the IBAN is mistyped or invalid.")
        return result
    result.bank_code, result.account = iban[4:7], iban[7:]
    result.bank_name = UAE_BANK_CODES.get(result.bank_code)
    if not result.bank_name:
        result.warnings.append(
            f"Bank identifier {result.bank_code} is not in the reference table; confirm the bank on the callback.")
    result.valid = True
    return result


def mask_iban(iban: str) -> str:
    iban = normalise_iban(iban)
    if len(iban) < 8:
        return iban
    return f"{iban[:4]} {iban[4:7]}* **** **** **{iban[-4:-2]} {iban[-2:]}"


def validate_trn(value: str) -> dict:
    trn = re.sub(r"[\s-]+", "", str(value or ""))
    errors = []
    if not trn.isdigit() or len(trn) != 15:
        errors.append("A UAE VAT TRN has exactly 15 digits.")
    elif not trn.startswith("100"):
        errors.append("A UAE VAT TRN begins with 100.")
    return {"trn": trn, "valid": not errors, "errors": errors,
            "note": "Format check only; confirm registration with the FTA TRN verification service."}


# --- Domain lookalike detection -------------------------------------------------

_HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e"), ("@", "a")]


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _skeleton(domain: str) -> str:
    d = domain.lower()
    for src, dst in _HOMOGLYPHS:
        d = d.replace(src, dst)
    return d.replace("-", "")


def _registrable(domain: str) -> str:
    """Strip common second-level suffixes so atlas.ae and atlas.co.ae compare on 'atlas'."""
    parts = domain.lower().split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "net", "org", "gov", "ac"}:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else parts[0]


def email_domain(email: str) -> str:
    email = str(email or "").strip().lower()
    return email.rsplit("@", 1)[1] if "@" in email else ""


EMAIL_RE = re.compile(r"^[a-z0-9._%+\-]+@[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]*[a-z0-9])?)+$", re.I)


def assess_domain(sender_email: str, saved_domain: str) -> dict:
    """Compare a sender's domain with the supplier's saved domain."""
    domain, saved = email_domain(sender_email), (saved_domain or "").lower().strip()
    out = {"domain": domain, "saved_domain": saved, "match": domain == saved, "lookalike": False,
           "free_mail": domain in FREE_MAIL, "distance": None, "similarity": None}
    if not domain or not saved or out["match"]:
        return out
    distance = levenshtein(domain, saved)
    longest = max(len(domain), len(saved))
    similarity = 1 - distance / longest
    skeleton_hit = _skeleton(domain) == _skeleton(saved)
    stem_a, stem_b = _registrable(domain), _registrable(saved)
    stem_distance = levenshtein(stem_a, stem_b)
    out.update(distance=distance, similarity=round(similarity, 3))
    # A near-identical domain that is not the saved one is a classic spoof pattern.
    out["lookalike"] = skeleton_hit or distance <= 2 or similarity >= .8 or (
        stem_a != stem_b and stem_distance <= 1 and len(stem_b) >= 4) or (stem_a == stem_b)
    return out
