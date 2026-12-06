"""PII recognisers with validators, shared by masking, restore and log redaction.

Design choices, frozen by tests:
* phone: 11 digits, ``1[3-9]`` prefix, optional ``+86``/``86`` country prefix;
* ID number: 18 chars, GB 11643 mod-11-2 checksum and real birth date required;
* email: conservative local-part/domain rules, TLD must be 2-24 letters;
* strings that merely look like PII (10 digits, bad checksum, no TLD) are left
  untouched and are never counted as masked entities;
* existing ``[[PHONE_n]]`` / ``[[IDNO_n]]`` / ``[[EMAIL_n]]`` tokens are
  protected spans, so a second pass cannot mask them again.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime

KIND_PHONE = "PHONE"
KIND_IDNO = "IDNO"
KIND_EMAIL = "EMAIL"
KINDS = (KIND_PHONE, KIND_IDNO, KIND_EMAIL)
_KIND_PRIORITY = {KIND_EMAIL: 3, KIND_IDNO: 2, KIND_PHONE: 1}

# Placeholders already emitted by this service. They are protected spans.
PLACEHOLDER_RE = re.compile(r"\[\[(?:PHONE|IDNO|EMAIL)_\d+\]\]")
PLACEHOLDER_TOKEN_RE = re.compile(r"\[\[(PHONE|IDNO|EMAIL)_(\d+)\]\]")

PHONE_RE = re.compile(r"(?<!\d)(?:\+?86[-\s]?)?(1[3-9]\d{9})(?!\d)")
IDNO_RE = re.compile(r"(?<![0-9A-Za-z])(\d{17}[\dXx])(?![0-9A-Za-z])")
EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"([A-Za-z0-9._%+\-]{1,64}@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9\-])"
)

_IDNO_WEIGHTS = (7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2)
_IDNO_CHECK = "10X98765432"
_DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9-]+$")
_TLD_RE = re.compile(r"^[A-Za-z]{2,24}$")


@dataclass(frozen=True)
class Entity:
    """One recognised value and the span it occupies in the source text."""

    kind: str
    value: str
    start: int
    end: int


def is_valid_phone(value: str) -> bool:
    return re.fullmatch(r"1[3-9]\d{9}", value) is not None


def is_valid_idno(value: str) -> bool:
    """GB 11643-1999: 17 digits + mod-11-2 check character (X allowed)."""
    if not isinstance(value, str):
        return False
    text = value.upper()
    if re.fullmatch(r"\d{17}[\dX]", text) is None:
        return False
    if text[:2] == "00":
        return False
    try:
        birthday = datetime.strptime(text[6:14], "%Y%m%d").date()
    except ValueError:
        return False
    if birthday.year < 1900 or birthday > date.today():
        return False
    total = sum(int(text[i]) * _IDNO_WEIGHTS[i] for i in range(17))
    return _IDNO_CHECK[total % 11] == text[17]


def is_valid_email(value: str) -> bool:
    """Conservative syntax check: no spaces, no quoted local part, real TLD."""
    if not isinstance(value, str) or len(value) > 254 or value.count("@") != 1:
        return False
    local, domain = value.rsplit("@", 1)
    if not local or len(local) > 64:
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    if any(len(label) == 0 or len(label) > 63 for label in labels):
        return False
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        return False
    if any(_DOMAIN_LABEL_RE.fullmatch(label) is None for label in labels):
        return False
    return _TLD_RE.fullmatch(labels[-1]) is not None


class Detector:
    """Find, redact and guard PII in arbitrary text."""

    def scan(self, text: str) -> list[Entity]:
        if not isinstance(text, str) or not text:
            return []
        protected = [match.span() for match in PLACEHOLDER_RE.finditer(text)]
        candidates: list[Entity] = []
        for match in PHONE_RE.finditer(text):
            value = match.group(1)
            if is_valid_phone(value):
                candidates.append(Entity(KIND_PHONE, value, match.start(), match.end()))
        for match in IDNO_RE.finditer(text):
            value = match.group(1)
            if is_valid_idno(value):
                candidates.append(Entity(KIND_IDNO, value, match.start(), match.end()))
        for match in EMAIL_RE.finditer(text):
            value = match.group(1)
            if is_valid_email(value):
                candidates.append(Entity(KIND_EMAIL, value, match.start(), match.end()))
        candidates.sort(key=lambda e: (e.start, -(e.end - e.start), _KIND_PRIORITY[e.kind]))
        found: list[Entity] = []
        cursor = -1
        for entity in candidates:
            if entity.start < cursor:
                continue
            if any(start < entity.end and entity.start < end for start, end in protected):
                continue
            found.append(entity)
            cursor = entity.end
        return found

    def has_pii(self, text: str) -> bool:
        return bool(self.scan(text))

    def redact(self, text: str) -> str:
        """Replace PII with a type-only marker for log lines."""
        entities = self.scan(text)
        if not entities:
            return text
        parts: list[str] = []
        cursor = 0
        for entity in entities:
            parts.append(text[cursor:entity.start])
            parts.append(f"[REDACTED:{entity.kind}]")
            cursor = entity.end
        parts.append(text[cursor:])
        return "".join(parts)
