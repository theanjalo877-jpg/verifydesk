"""UAE IBAN / TRN validation, look-alike domains and triage scoring."""
import pytest

from verifydesk.seed import demo_iban
from verifydesk.triage import assess
from verifydesk.uae import assess_domain, levenshtein, mask_iban, mod97, validate_trn, validate_uae_iban

VALID = "AE070331234567890123456"


def test_valid_uae_iban_with_bank_mapping():
    r = validate_uae_iban("ae07 0331 2345 6789 0123 456")
    assert r.valid and not r.errors
    assert r.bank_code == "033" and "Mashreq" in r.bank_name
    assert r.masked.startswith("AE07 033") and r.masked.endswith("56")


@pytest.mark.parametrize("bad", [
    "AE080331234567890123456",   # check digits wrong
    "AE070331234567890123457",   # last digit flipped
    "AE070331234567890123465",   # transposition
    "AE07033123456789012345",    # 22 characters
    "AE0703312345678901234567",  # 24 characters
    "GB070331234567890123456",   # not UAE
    "AE07033123456789012345X",   # letter in BBAN
    "",
])
def test_invalid_ibans_rejected(bad):
    assert not validate_uae_iban(bad).valid


def test_every_single_digit_error_is_caught():
    for i in range(4, 23):
        for d in "0123456789":
            if d == VALID[i]:
                continue
            assert not validate_uae_iban(VALID[:i] + d + VALID[i + 1:]).valid


def test_mod97_reference_value():
    # ISO 13616 worked example (GB82 WEST 1234 5698 7654 32) rearranged to digits
    assert mod97("GB82WEST12345698765432") == 1


def test_unknown_bank_code_is_warning_not_error():
    r = validate_uae_iban(demo_iban("999", "1234567890"))
    assert r.valid and r.warnings and r.bank_name is None


def test_demo_iban_generator_produces_valid_ibans():
    for code in ("023", "024", "026", "030", "033", "035", "040", "050"):
        assert validate_uae_iban(demo_iban(code, "1234567890")).valid


def test_mask_hides_account():
    assert "234567890" not in mask_iban(VALID)


@pytest.mark.parametrize("trn,ok", [("100234567890003", True), ("100 2345 6789 0003", True),
                                    ("200234567890003", False), ("10023456789000", False), ("1002345678900031", False)])
def test_trn_format(trn, ok):
    assert validate_trn(trn)["valid"] is ok


def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3


@pytest.mark.parametrize("sender,lookalike", [
    ("a@atIas-parts.ae", True), ("a@atlas-parts.co", True), ("a@atlasparts.ae", True),
    ("a@atlas-partss.ae", True), ("a@harbour.ae", False), ("a@unrelated-firm.ae", False),
])
def test_lookalike_domains(sender, lookalike):
    assert assess_domain(sender, "atlas-parts.ae")["lookalike"] is lookalike


def test_exact_domain_and_free_mail():
    assert assess_domain("x@atlas-parts.ae", "atlas-parts.ae")["match"] is True
    assert assess_domain("x@gmail.com", "atlas-parts.ae")["free_mail"] is True


SUPPLIER = {"domain": "atlas-parts.ae", "contact_phone": "+971 4 555 0102", "bank_code": "026", "bank_name": "Emirates NBD"}


def _assess(message, sender="x@atlas-parts.ae", duplicate_suppliers=()):
    return assess(message=message, sender_email=sender, supplier=SUPPLIER,
                  iban=validate_uae_iban(demo_iban("026", "1111111111")).as_dict(),
                  duplicate_suppliers=list(duplicate_suppliers), open_requests_for_iban=[])


def test_triage_flags_pressure_and_is_advisory():
    t = _assess("URGENT: change today, keep this confidential and do not call the old number.", sender="x@atIas-parts.ae")
    codes = {s["code"] for s in t["signals"]}
    assert {"urgency", "secrecy", "avoid_callback", "lookalike_domain"} <= codes
    assert t["level"] == "High"
    assert t["advisory"].startswith("Advisory only")


def test_triage_negation_not_counted_as_urgency():
    t = _assess("New account from next quarter. No urgent payment is requested.")
    assert "urgency" not in {s["code"] for s in t["signals"]}


def test_duplicate_iban_is_high_weight():
    t = _assess("Please update our account details.", duplicate_suppliers=["SUP-009"])
    assert any(s["code"] == "duplicate_iban" for s in t["signals"])
    assert t["score"] >= 45
