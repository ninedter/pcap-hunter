"""DNS query/response analysis for threat detection.

Provides detection for:
- DGA (Domain Generation Algorithm) domains
- DNS tunneling indicators
- Fast flux DNS behavior
"""

from __future__ import annotations

import logging
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

import pandas as pd

from app.pipeline.state import PhaseHandle
from app.pipeline.zeek import parse_zeek_timestamp
from app.services.lineage import clean_uid, dns_observation_evidence

if TYPE_CHECKING:
    from app.detectors.profiles import DetectionProfile

logger = logging.getLogger(__name__)

# --- Domain Validation Constants ---
MAX_DOMAIN_LENGTH = 253  # RFC 1035
MAX_LABEL_LENGTH = 63  # RFC 1035
VALID_DOMAIN_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9\-_.]*[a-z0-9])?$", re.IGNORECASE)
IP_LIKE_PATTERN = re.compile(r"^[\d.]+$")


def validate_domain(domain: str) -> bool:
    """
    Validate domain name to prevent ReDoS and injection attacks.

    Args:
        domain: Domain name to validate

    Returns:
        True if domain is valid, False otherwise
    """
    if not domain or not isinstance(domain, str):
        return False

    # Check total length (RFC 1035)
    if len(domain) > MAX_DOMAIN_LENGTH:
        return False

    # Check each label length
    labels = domain.split(".")
    if not all(0 < len(label) <= MAX_LABEL_LENGTH for label in labels):
        return False

    # Check for valid characters (alphanumeric, hyphen, dot, underscore for DNS)
    return bool(VALID_DOMAIN_PATTERN.match(domain))


# Known legitimate suffixes (CDNs, cloud providers) that often have high entropy
# subdomains and rotate many addresses with low TTLs by design.
ENTROPY_WHITELIST_TLDS = {
    "cloudfront.net",
    "amazonaws.com",
    "akamaiedge.net",
    "akadns.net",
    "akamai.net",
    "akamaihd.net",
    "edgekey.net",
    "edgesuite.net",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",
    "1e100.net",
    "cloudflare.com",
    "cloudflare.net",
    "fastly.net",
    "fastlylb.net",
    "azureedge.net",
    "azurefd.net",
    "trafficmanager.net",
    "msedge.net",
    "windows.net",
    "fbcdn.net",
    "llnwd.net",
    "cdn77.org",
}

# Multi-label public suffixes. No public-suffix-list dependency is available, so
# this embeds the common country-code second-level registries; anything else is
# treated as a single-label TLD (registrable domain = last two labels).
# fmt: off
MULTI_PART_SUFFIXES = frozenset(
    {
        # United Kingdom
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk", "net.uk", "sch.uk", "nhs.uk",
        # Australia / New Zealand
        "com.au", "net.au", "org.au", "edu.au", "gov.au", "id.au", "asn.au",
        "co.nz", "net.nz", "org.nz", "govt.nz", "ac.nz", "school.nz",
        # Japan / Korea / China / Taiwan / Hong Kong
        "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp", "gr.jp", "lg.jp",
        "co.kr", "or.kr", "ne.kr", "go.kr", "ac.kr", "re.kr",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
        "com.tw", "net.tw", "org.tw", "edu.tw", "gov.tw", "idv.tw",
        "com.hk", "net.hk", "org.hk", "edu.hk", "gov.hk", "idv.hk",
        # South / South-East Asia
        "co.in", "net.in", "org.in", "gen.in", "firm.in", "ind.in", "ac.in", "edu.in", "gov.in", "res.in",
        "com.sg", "net.sg", "org.sg", "edu.sg", "gov.sg",
        "com.my", "net.my", "org.my", "edu.my", "gov.my",
        "co.id", "or.id", "ac.id", "go.id", "web.id",
        "co.th", "or.th", "ac.th", "go.th", "in.th",
        "com.ph", "net.ph", "org.ph", "edu.ph", "gov.ph",
        "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
        "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk",
        "com.bd", "net.bd", "org.bd",
        # Americas
        "com.br", "net.br", "org.br", "gov.br", "edu.br",
        "com.mx", "net.mx", "org.mx", "gob.mx", "edu.mx",
        "com.ar", "net.ar", "org.ar", "gob.ar", "edu.ar",
        "com.co", "net.co", "org.co", "edu.co", "gov.co",
        "com.pe", "com.ve", "com.ec", "com.uy", "com.py", "com.bo", "com.do", "com.gt", "com.pa",
        # Europe / Middle East / Africa
        "com.tr", "net.tr", "org.tr", "gov.tr", "edu.tr", "gen.tr", "web.tr",
        "co.za", "net.za", "org.za", "gov.za", "ac.za", "web.za",
        "co.il", "org.il", "net.il", "ac.il", "gov.il",
        "com.sa", "net.sa", "org.sa", "edu.sa", "gov.sa",
        "com.eg", "net.eg", "org.eg", "edu.eg", "gov.eg",
        "com.ng", "org.ng", "gov.ng", "edu.ng",
        "co.ke", "or.ke", "go.ke", "ac.ke",
        "com.ua", "net.ua", "org.ua", "gov.ua", "edu.ua",
        "com.pl", "net.pl", "org.pl", "edu.pl", "gov.pl",
        "com.ru", "net.ru", "org.ru",
        "com.es", "org.es", "nom.es", "gob.es", "edu.es",
        "com.pt", "org.pt", "gov.pt", "edu.pt",
        "com.gr", "net.gr", "org.gr", "edu.gr", "gov.gr",
        "co.at", "or.at", "ac.at", "gv.at",
        "co.hu", "com.ro", "co.rs", "com.cy", "com.mt",
        "co.ae", "net.ae", "org.ae", "gov.ae", "ac.ae",
        "com.qa", "com.kw", "com.bh", "com.om", "com.jo", "com.lb",
        "co.ir", "ac.ir", "gov.ir",
    }
)
# fmt: on

# Most frequent English letter pairs. Pronounceable names (dictionary words and
# brand names alike) are built largely from these; uniformly random strings hit
# them only ~18% of the time (the set covers 120 of the 676 possible pairs).
COMMON_BIGRAMS = frozenset(
    [
        "th",
        "he",
        "in",
        "er",
        "an",
        "re",
        "on",
        "at",
        "en",
        "nd",
        "ti",
        "es",
        "or",
        "te",
        "of",
        "ed",
        "is",
        "it",
        "al",
        "ar",
        "st",
        "to",
        "nt",
        "ng",
        "se",
        "ha",
        "as",
        "ou",
        "io",
        "le",
        "ve",
        "co",
        "me",
        "de",
        "hi",
        "ri",
        "ro",
        "ic",
        "ne",
        "ea",
        "ra",
        "ce",
        "li",
        "ch",
        "ll",
        "be",
        "ma",
        "si",
        "om",
        "ur",
        "ca",
        "el",
        "ta",
        "la",
        "ns",
        "di",
        "fo",
        "ho",
        "pe",
        "ec",
        "pr",
        "no",
        "ct",
        "us",
        "ac",
        "ot",
        "il",
        "tr",
        "ly",
        "nc",
        "et",
        "ut",
        "ss",
        "so",
        "rs",
        "un",
        "lo",
        "wa",
        "ge",
        "ie",
        "wh",
        "ee",
        "wi",
        "em",
        "ad",
        "ol",
        "rt",
        "po",
        "we",
        "na",
        "ul",
        "ni",
        "ts",
        "mo",
        "ow",
        "pa",
        "im",
        "mi",
        "ai",
        "sh",
        "ir",
        "su",
        "id",
        "os",
        "iv",
        "ia",
        "am",
        "fi",
        "ci",
        "vi",
        "pl",
        "ig",
        "tu",
        "ev",
        "ld",
        "ry",
        "mp",
        "fe",
        "bl",
        "ab",
    ]
)

# Common benign long domain patterns (pre-compiled for performance)
BENIGN_PATTERNS = [
    re.compile(r"^_dmarc\."),
    re.compile(r"^_domainkey\."),
    re.compile(r"^_acme-challenge\."),
    re.compile(r"^autodiscover\."),
    re.compile(r"^selector[12]\."),
]

# --- Detection Thresholds ---
DGA_SCORE_THRESHOLD = 0.3
DGA_CONFIRMED_THRESHOLD = 0.5
TUNNELING_SCORE_THRESHOLD = 0.2
TUNNELING_CONFIRMED_THRESHOLD = 0.5
TUNNELING_MIN_SUBDOMAINS = 5
FAST_FLUX_SCORE_THRESHOLD = 0.2
FAST_FLUX_CONFIRMED_THRESHOLD = 0.5
# A quiet second half can be a fixed proxy pool. Downrank a reused pool
# only with corroboration: a consistent alias into known CDN infrastructure
# or a TTL outside the low-TTL band with fewer than the many-address limit.
# 0.25 takes a mild 0.55 stable-pool score below the 0.5 alert gate.
FAST_FLUX_LOW_TTL = 60
STABLE_POOL_MIN_RESPONSES = 8
STABLE_POOL_LATE_NOVELTY = 0.25
STABLE_POOL_PENALTY = 0.25
STABLE_POOL_REUSE_RATIO = 0.5
FAST_FLUX_TOP_DOMAINS = 50
NXDOMAIN_RATIO_THRESHOLD = 0.3
QUERY_VELOCITY_THRESHOLD = 50  # queries per second
# A rate is only meaningful over a sustained window: 10 lookups in 0.1 s is one
# page load, not 100 qps. Shorter bursts are rated as if spread over this window.
QUERY_VELOCITY_MIN_WINDOW_SECONDS = 5.0
# Labels shorter than this carry too little signal to score for randomness.
DGA_MIN_LABEL_LENGTH = 6
# Random-looking subdomain labels are routinely benign (tenant ids, tracking
# tokens), so they count for less than a random-looking registrable label.
DGA_SUBDOMAIN_WEIGHT = 0.7

# --- Result Limits ---
MAX_DGA_RESULTS = 50
MAX_TUNNELING_RESULTS = 20
MAX_FAST_FLUX_RESULTS = 20
MAX_TOP_QUERIED = 20
MAX_COMMON_INDICATORS = 100


@dataclass
class DNSRecord:
    """Parsed DNS query/response record."""

    ts: float
    src: str
    dst: str
    query: str
    qtype: str
    rcode: str = ""
    answers: list[str] = field(default_factory=list)
    ttls: list[int] = field(default_factory=list)
    uid: str = ""
    # False when the log row had no usable time. ``ts`` is then a 0.0 placeholder that keeps
    # ordering code working and must not be reported as a time.
    timed: bool = True


@dataclass
class DGAResult:
    """DGA detection result for a domain."""

    domain: str
    score: float  # 0-1, higher = more likely DGA
    entropy: float
    consonant_ratio: float
    digit_ratio: float
    length: int
    is_dga: bool
    reason: str
    # Label the metrics above were computed on, and its entropy as a fraction of
    # the maximum possible for a string of that length (0-1).
    analyzed_label: str = ""
    normalized_entropy: float = 0.0


@dataclass
class TunnelingResult:
    """DNS tunneling detection result."""

    domain: str
    subdomain_count: int
    avg_subdomain_length: float
    max_subdomain_length: int
    unique_subdomains: int
    query_volume: int
    txt_record_ratio: float
    score: float  # 0-1, higher = more likely tunneling
    is_tunneling: bool
    reason: str
    first_seen: float | None = None  # epoch seconds of the first/last matching query
    last_seen: float | None = None


@dataclass
class FastFluxResult:
    """Fast flux detection result."""

    domain: str
    unique_ips: int
    ip_changes: int
    min_ttl: int
    avg_ttl: float
    time_window: float  # seconds
    score: float
    is_fast_flux: bool
    reason: str


def calculate_entropy(s: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0.0
    freq = Counter(s.lower())
    length = len(s)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())


def calculate_consonant_ratio(s: str) -> float:
    """Calculate ratio of consonants to total alphabetic characters."""
    s = s.lower()
    consonants = set("bcdfghjklmnpqrstvwxyz")
    alpha_chars = [c for c in s if c.isalpha()]
    if not alpha_chars:
        return 0.0
    consonant_count = sum(1 for c in alpha_chars if c in consonants)
    return consonant_count / len(alpha_chars)


def calculate_digit_ratio(s: str) -> float:
    """Calculate ratio of digits to total characters."""
    if not s:
        return 0.0
    digit_count = sum(1 for c in s if c.isdigit())
    return digit_count / len(s)


def normalized_entropy(s: str) -> float:
    """Shannon entropy as a fraction of the maximum possible for the string's length.

    Raw entropy is bounded by ``log2(len(s))``, so a fixed bit threshold can never
    fire on short labels; the normalised form is comparable across lengths.

    Args:
        s: String to measure.

    Returns:
        Value in ``[0, 1]``; 0.0 for strings shorter than two characters.
    """
    if not s or len(s) < 2:
        return 0.0
    return min(calculate_entropy(s) / math.log2(len(s)), 1.0)


def split_registrable_domain(domain: str) -> tuple[str, str, str]:
    """Split a name into subdomain, registrable label and public suffix.

    The single source of truth for "which part is the registered domain": DGA
    scoring, tunneling grouping and the per-domain record index all use it, so
    they can never disagree about where a name's base domain starts.

    Multi-label suffixes come from the embedded ``MULTI_PART_SUFFIXES`` set;
    every other name is treated as having a single-label TLD.

    Args:
        domain: Domain name (any case, trailing dot tolerated).

    Returns:
        ``(subdomain, name, suffix)``. Single-label input yields ``("", domain, "")``;
        a bare public suffix such as ``co.uk`` yields ``("", "co", "uk")``.
    """
    parts = domain.lower().strip(".").split(".")
    if len(parts) < 2:
        return "", domain, ""

    suffix_labels = 2 if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES else 1
    name_idx = len(parts) - suffix_labels - 1
    return ".".join(parts[:name_idx]), parts[name_idx], ".".join(parts[name_idx + 1 :])


def registrable_domain(domain: str) -> str:
    """Return the registrable (base) domain of a name, lower-cased.

    Args:
        domain: Domain name.

    Returns:
        ``name.suffix`` (e.g. ``example.co.uk`` for ``x.example.co.uk``), or the
        lower-cased input when it has no dot.
    """
    _, name, suffix = split_registrable_domain(domain)
    return f"{name}.{suffix}".lower() if suffix else name.lower().strip(".")


def extract_domain_parts(domain: str) -> tuple[str, str, str]:
    """
    Extract subdomain, domain, and TLD from a domain name.

    Returns:
        (subdomain, domain, tld)
    """
    return split_registrable_domain(domain)


def is_whitelisted_domain(domain: str) -> bool:
    """Check if domain is in whitelist (CDNs, cloud providers, etc.)."""
    domain_lower = domain.lower()
    for tld in ENTROPY_WHITELIST_TLDS:
        if domain_lower.endswith(f".{tld}") or domain_lower == tld:
            return True
    return any(pattern.match(domain_lower) for pattern in BENIGN_PATTERNS)


_VOWELS = frozenset("aeiou")
_ALPHA_RUN_PATTERN = re.compile(r"[a-z]+")
_HEX_LABEL_PATTERN = re.compile(r"^[0-9a-f]+$")


def _common_bigram_ratio(label: str) -> float | None:
    """Fraction of adjacent letter pairs that are common English bigrams.

    Returns:
        Ratio in ``[0, 1]``, or None when the label has fewer than four letter
        pairs (too little evidence either way).
    """
    pairs = 0
    common = 0
    for run in _ALPHA_RUN_PATTERN.findall(label.lower()):
        for i in range(len(run) - 1):
            pairs += 1
            if run[i : i + 2] in COMMON_BIGRAMS:
                common += 1
    if pairs < 4:
        return None
    return common / pairs


def _max_consonant_run(label: str) -> int:
    """Length of the longest run of consecutive consonant letters ("y" counts as a vowel)."""
    longest = current = 0
    for ch in label.lower():
        if ch.isalpha() and ch not in _VOWELS and ch != "y":
            current += 1
            longest = max(longest, current)
        else:
            current = 0
    return longest


def _score_label_randomness(label: str, *, profile: DetectionProfile | None = None) -> tuple[float, list[str]]:
    """Score how machine-generated a single DNS label looks.

    Combines pronounceability (common letter pairs, vowel balance, consonant
    runs) with digit mixing and length-normalised entropy. No single feature can
    reach the confirmation threshold on its own, which keeps ordinary brand names
    with one odd property (``cloudflare`` has near-maximal entropy) unflagged.

    Args:
        label: One DNS label, without dots.

    Returns:
        ``(score, reasons)`` with score in ``[0, 1]``.
    """
    compact = label.lower().replace("-", "").replace("_", "")
    length = len(compact)
    if length < DGA_MIN_LABEL_LENGTH:
        return 0.0, []

    letters = sum(1 for c in compact if c.isalpha())
    digit_ratio = calculate_digit_ratio(compact)
    consonant_ratio = calculate_consonant_ratio(compact)
    norm_entropy = normalized_entropy(compact)
    bigram_ratio = _common_bigram_ratio(label)
    consonant_run = _max_consonant_run(compact)

    score = 0.0
    reasons: list[str] = []

    # Unpronounceable: almost no familiar letter pairs
    if bigram_ratio is not None:
        if bigram_ratio < 0.25:
            score += 0.35
            reasons.append(f"few common letter pairs ({bigram_ratio:.0%})")
        elif bigram_ratio < 0.4:
            score += 0.15

    if letters >= 5:
        # Vowel starvation
        if consonant_ratio > 0.8:
            score += 0.2
            reasons.append(f"high consonant ratio ({consonant_ratio:.2f})")
        elif consonant_ratio > 0.7:
            score += 0.1

        # Compound words reach five ("crowdstrike", "strengths"); six is rare.
        if consonant_run >= 6:
            score += 0.15
            reasons.append(f"consonant run of {consonant_run}")
        elif consonant_run == 5:
            score += 0.05

        if consonant_ratio == 1.0 and letters > 5:
            score += 0.1
            reasons.append("no vowels")

    # Letters and digits interleaved (pure numbers are not DGA-like)
    if letters >= 3:
        if digit_ratio > 0.3:
            score += 0.25
            reasons.append(f"high digit ratio ({digit_ratio:.2f})")
        elif digit_ratio > 0.15:
            score += 0.1

    # Long hexadecimal strings (hash-derived DGAs)
    if length >= 12 and letters and digit_ratio > 0 and _HEX_LABEL_PATTERN.match(compact):
        score += 0.2
        reasons.append("hexadecimal-looking")

    # Near-uniform character distribution, only meaningful on longer labels
    if length >= 10 and norm_entropy > (profile.get("dga_entropy_ratio_threshold") if profile else 0.9):
        score += 0.1
        reasons.append(f"high entropy ({norm_entropy:.0%} of maximum)")

    if length > 15:
        score += 0.1
        reasons.append(f"long name ({length} chars)")

    # Short labels are dominated by abbreviations ("sndcdn", "nflximg") that look
    # random by every measure above; discount them rather than trust the signal.
    if length < 8:
        score *= 0.45
    elif length < 10:
        score *= 0.8

    return round(min(score, 1.0), 4), reasons


def _is_identifier_label(label: str) -> bool:
    """True for subdomain labels that look like machine ids rather than names.

    Hex ids, numbered hosts and tenant/tracking tokens (``a1b2c3d4e5f6``,
    ``edge-12ab``, ``r3---sn-ab5l6nzr``) are everyday CDN and SaaS hostnames.
    Any digit in a subdomain label is treated as an id marker; a random-looking
    *registrable* label is still scored in full.
    """
    return any(c.isdigit() for c in label) or label.startswith("_")


def detect_dga(domain: str, *, profile: DetectionProfile | None = None) -> DGAResult:
    """
    Detect if a domain is likely generated by a DGA.

    Scores the registrable label (``xkqjzvbnmwpl`` in ``www.xkqjzvbnmwpl.com``)
    and, at reduced weight, the longest non-identifier subdomain label, then
    reports whichever looks more machine-generated. Heuristics per label:
    - Pronounceability (common letter pairs, consonant ratio and runs)
    - Digit mixing
    - Shannon entropy normalised by ``log2(length)``
    - Length

    Args:
        domain: Domain name to analyze

    Returns:
        DGAResult with detection details. ``entropy``/``consonant_ratio``/
        ``digit_ratio``/``length`` describe ``analyzed_label``.
    """
    subdomain, name, _suffix = split_registrable_domain(domain)

    analyze_part = name
    score, reasons = _score_label_randomness(name, profile=profile)

    sub_labels = [label for label in subdomain.split(".") if label and not _is_identifier_label(label)]
    if sub_labels:
        longest = max(sub_labels, key=len)
        sub_score, sub_reasons = _score_label_randomness(longest, profile=profile)
        sub_score = round(sub_score * DGA_SUBDOMAIN_WEIGHT, 4)
        if sub_score > score:
            analyze_part, score = longest, sub_score
            reasons = [*sub_reasons, "subdomain label"]

    entropy = calculate_entropy(analyze_part)
    consonant_ratio = calculate_consonant_ratio(analyze_part)
    digit_ratio = calculate_digit_ratio(analyze_part)
    length = len(analyze_part)

    # Whitelist check
    if is_whitelisted_domain(domain):
        score *= 0.3
        reasons.append("whitelisted domain type")

    is_dga = score >= (profile.get("dga_confirmed_threshold") if profile else DGA_CONFIRMED_THRESHOLD)

    return DGAResult(
        domain=domain,
        score=min(score, 1.0),
        entropy=entropy,
        consonant_ratio=consonant_ratio,
        digit_ratio=digit_ratio,
        length=length,
        is_dga=is_dga,
        reason="; ".join(reasons) if reasons else "normal",
        analyzed_label=analyze_part,
        normalized_entropy=normalized_entropy(analyze_part),
    )


def detect_tunneling(
    dns_records: list[DNSRecord],
    domain: str,
    *,
    pre_filtered: list[DNSRecord] | None = None,
    profile: DetectionProfile | None = None,
) -> TunnelingResult:
    """
    Detect DNS tunneling indicators for a domain.

    Tunneling indicators:
    - Many unique subdomains (encoded data)
    - Long subdomain labels
    - High volume of TXT queries
    - Regular query patterns

    Args:
        dns_records: List of DNS records to analyze (used as fallback)
        domain: Base domain to analyze
        pre_filtered: Pre-filtered records for this domain's base domain.
            If provided, skips the O(N) scan of dns_records.

    Returns:
        TunnelingResult with detection details
    """
    domain_lower = domain.lower().strip(".")
    dotted_suffix = f".{domain_lower}"
    # Use pre-filtered records (already scoped to base domain) when given, else
    # scan all records (backward compatible). Match on a label boundary so
    # "notexample.com" is not counted under "example.com".
    candidates = pre_filtered if pre_filtered is not None else dns_records
    relevant = [r for r in candidates if (q := r.query.lower().strip(".")) == domain_lower or q.endswith(dotted_suffix)]

    if not relevant:
        return TunnelingResult(
            domain=domain,
            subdomain_count=0,
            avg_subdomain_length=0,
            max_subdomain_length=0,
            unique_subdomains=0,
            query_volume=0,
            txt_record_ratio=0,
            score=0,
            is_tunneling=False,
            reason="no data",
        )

    # Extract subdomains
    subdomains = []
    for r in relevant:
        query = r.query.lower().strip(".")
        if query != domain_lower and query.endswith(dotted_suffix):
            subdomain = query[: -(len(domain_lower) + 1)]
            subdomains.append(subdomain)

    # Calculate metrics
    unique_subdomains = len(set(subdomains))
    subdomain_lengths = [len(s) for s in subdomains] if subdomains else [0]
    avg_length = sum(subdomain_lengths) / len(subdomain_lengths)
    max_length = max(subdomain_lengths)

    txt_queries = sum(1 for r in relevant if r.qtype.upper() in ("TXT", "16"))
    txt_ratio = txt_queries / len(relevant) if relevant else 0

    # Scoring
    score = 0.0
    reasons = []

    # Many unique subdomains (data exfiltration)
    if unique_subdomains > 100:
        score += 0.3
        reasons.append(f"{unique_subdomains} unique subdomains")
    elif unique_subdomains > 50:
        score += 0.2
    elif unique_subdomains > 20:
        score += 0.1

    # Long subdomains (encoded data)
    if avg_length > 30:
        score += 0.25
        reasons.append(f"avg subdomain length {avg_length:.1f}")
    elif avg_length > 20:
        score += 0.15

    if max_length > 50:
        score += 0.15
        reasons.append(f"max subdomain length {max_length}")

    # High TXT record ratio
    if txt_ratio > 0.5:
        score += 0.2
        reasons.append(f"high TXT ratio ({txt_ratio:.1%})")
    elif txt_ratio > 0.2:
        score += 0.1

    # High query volume
    if len(relevant) > 500:
        score += 0.1
        reasons.append(f"{len(relevant)} queries")

    is_tunneling = score >= (
        profile.get("dns_tunnel_confirmed_threshold") if profile else TUNNELING_CONFIRMED_THRESHOLD
    )

    return TunnelingResult(
        domain=domain,
        subdomain_count=len(subdomains),
        avg_subdomain_length=avg_length,
        max_subdomain_length=max_length,
        unique_subdomains=unique_subdomains,
        query_volume=len(relevant),
        txt_record_ratio=txt_ratio,
        score=min(score, 1.0),
        is_tunneling=is_tunneling,
        reason="; ".join(reasons) if reasons else "normal",
        first_seen=min((r.ts for r in relevant if r.timed), default=None),
        last_seen=max((r.ts for r in relevant if r.timed), default=None),
    )


def _count_ip_changes(response_sets: list[frozenset[str]]) -> int:
    """Count responses that introduce at least one IP not seen in earlier responses."""
    changes = 0
    seen_ips: set[str] = set()
    for idx, ips in enumerate(response_sets):
        if idx > 0 and not ips <= seen_ips:
            changes += 1
        seen_ips |= ips
    return changes


def _late_address_novelty(response_sets: list[frozenset[str]]) -> float | None:
    """Fraction of second-half responses that introduce an address not seen yet.

    Args:
        response_sets: Address sets in time order, one per response that had IPs.

    Returns:
        None when there are fewer than ``STABLE_POOL_MIN_RESPONSES`` responses.
        Otherwise a value in ``[0, 1]``.
    """
    if len(response_sets) < STABLE_POOL_MIN_RESPONSES:
        return None
    midpoint = len(response_sets) // 2
    seen: set[str] = set()
    for addresses in response_sets[:midpoint]:
        seen |= addresses
    late = response_sets[midpoint:]
    novel = 0
    for addresses in late:
        if not addresses <= seen:
            novel += 1
        seen |= addresses
    return novel / len(late)


def _has_consistent_cdn_alias(records: list[DNSRecord]) -> bool:
    """Read CNAME context from Zeek answers without resolving on the network."""
    aliases = None
    for record in records:
        if not record.answers:
            continue
        answers = {answer.lower().rstrip(".") for answer in record.answers}
        if aliases is None:
            aliases = {
                answer for answer in answers if any(answer.endswith("." + suffix) for suffix in ENTROPY_WHITELIST_TLDS)
            }
        else:
            aliases &= answers
        if not aliases:
            return False
    return bool(aliases)


def detect_fast_flux(
    dns_records: list[DNSRecord],
    domain: str,
    *,
    pre_filtered: list[DNSRecord] | None = None,
    profile: DetectionProfile | None = None,
) -> FastFluxResult:
    """
    Detect fast flux DNS behavior.

    Fast flux indicators:
    - Many unique IP addresses for same domain
    - Low TTL values
    - Frequent IP changes in short time

    Args:
        dns_records: List of DNS records to analyze (used as fallback)
        domain: Domain to analyze
        pre_filtered: Pre-filtered records for this domain's base domain.
            If provided, skips the O(N) scan of dns_records.

    Returns:
        FastFluxResult with detection details
    """
    domain_lower = domain.lower()
    if pre_filtered is not None:
        relevant = [r for r in pre_filtered if r.query.lower() == domain_lower and r.answers]
    else:
        relevant = [r for r in dns_records if r.query.lower() == domain_lower and r.answers]

    if not relevant:
        return FastFluxResult(
            domain=domain,
            unique_ips=0,
            ip_changes=0,
            min_ttl=0,
            avg_ttl=0,
            time_window=0,
            score=0,
            is_fast_flux=False,
            reason="no A/AAAA records",
        )

    # Collect the address set of each response, in time order (untimed after timed),
    # while keeping a timed-only view for rate and late-novelty calculations.
    all_ips: set[str] = set()
    all_ttls: list[int] = []
    timestamps: list[float] = []
    response_sets: list[frozenset[str]] = []
    timed_response_sets: list[frozenset[str]] = []

    for r in sorted(relevant, key=lambda rec: (not rec.timed, rec.ts)):
        # Filter for IP-like answers (A/AAAA records)
        ips = frozenset(a for a in r.answers if IP_LIKE_PATTERN.match(a) or ":" in a)
        if r.timed:
            timestamps.append(r.ts)
            if ips:
                timed_response_sets.append(ips)
        if ips:
            response_sets.append(ips)
            all_ips |= ips
        all_ttls.extend(r.ttls)

    unique_ips = len(all_ips)
    time_window = max(timestamps) - min(timestamps) if len(timestamps) > 1 else 0
    ip_changes = _count_ip_changes(response_sets)
    timed_ip_changes = _count_ip_changes(timed_response_sets)

    min_ttl = min(all_ttls) if all_ttls else 0
    avg_ttl = sum(all_ttls) / len(all_ttls) if all_ttls else 0

    # Scoring
    score = 0.0
    reasons = []
    many_ip_limit = profile.get("fast_flux_unique_ips") if profile else 10

    # Many unique IPs
    if unique_ips > many_ip_limit:
        score += 0.3
        reasons.append(f"{unique_ips} unique IPs")
    elif unique_ips > 5:
        score += 0.2
    elif unique_ips > 3:
        score += 0.1

    # Low TTL
    if 0 < min_ttl < FAST_FLUX_LOW_TTL:
        score += 0.25
        reasons.append(f"low TTL ({min_ttl}s)")
    elif min_ttl > 0 and min_ttl < 300:
        score += 0.1

    # Frequent IP changes (measured over timed responses only)
    if time_window > 0:
        changes_per_minute = (timed_ip_changes / time_window) * 60
        if changes_per_minute > 2:
            score += 0.25
            reasons.append(f"frequent IP changes ({changes_per_minute:.1f}/min)")
        elif changes_per_minute > 0.5:
            score += 0.1

    if len(timed_response_sets) >= STABLE_POOL_MIN_RESPONSES:
        novelty_sets = timed_response_sets
    else:
        novelty_sets = [
            ips for r in relevant if (ips := frozenset(a for a in r.answers if IP_LIKE_PATTERN.match(a) or ":" in a))
        ]
    late_novelty = _late_address_novelty(novelty_sets)
    novelty_unique_ips = len({ip for ips in novelty_sets for ip in ips})
    reused = novelty_unique_ips <= len(novelty_sets) * STABLE_POOL_REUSE_RATIO
    if late_novelty is not None and late_novelty < STABLE_POOL_LATE_NOVELTY:
        reasons.append(f"stable address pool (late novelty {late_novelty:.2f})")
        if reused:
            reasons.append("address pool reused")
            # Zeek records CNAME targets alongside address answers. A shared
            # CDN alias across responses corroborates the CDN interpretation.
            moderate_pool = min_ttl >= FAST_FLUX_LOW_TTL and unique_ips <= many_ip_limit
            if moderate_pool or _has_consistent_cdn_alias(relevant):
                score *= STABLE_POOL_PENALTY

    # CDNs and cloud load balancers rotate large low-TTL pools by design
    if is_whitelisted_domain(domain):
        score *= 0.3
        reasons.append("whitelisted domain type")

    is_fast_flux = score >= (profile.get("fast_flux_confirmed_threshold") if profile else FAST_FLUX_CONFIRMED_THRESHOLD)

    return FastFluxResult(
        domain=domain,
        unique_ips=unique_ips,
        ip_changes=ip_changes,
        min_ttl=min_ttl,
        avg_ttl=avg_ttl,
        time_window=time_window,
        score=min(score, 1.0),
        is_fast_flux=is_fast_flux,
        reason="; ".join(reasons) if reasons else "normal",
    )


def analyze_nxdomain(records: list[DNSRecord]) -> dict[str, Any]:
    """
    Analyze NXDOMAIN response ratios per source IP.

    High NXDOMAIN ratios indicate DGA activity or domain enumeration.

    Args:
        records: List of DNS records

    Returns:
        Dict with nxdomain_count, nxdomain_ratio, and per-source breakdown
    """
    nxdomain_codes = {"NXDOMAIN", "3", "NXDomain"}
    total = len(records)
    if total == 0:
        return {"nxdomain_count": 0, "nxdomain_ratio": 0.0, "sources": []}

    nxdomain_records = [record for record in records if record.rcode in nxdomain_codes]
    nxdomain_count = len(nxdomain_records)
    nxdomain_ratio = nxdomain_count / total

    # Per-source breakdown
    src_total: dict[str, int] = defaultdict(int)
    src_nxdomain: dict[str, list[DNSRecord]] = defaultdict(list)
    for r in records:
        src_total[r.src] += 1
    for record in nxdomain_records:
        src_nxdomain[record.src].append(record)

    sources = []
    for src, failures in sorted(src_nxdomain.items(), key=lambda item: -len(item[1])):
        nx_count = len(failures)
        total_q = src_total[src]
        ratio = nx_count / total_q if total_q > 0 else 0
        if ratio > 0.1:  # Only include sources with >10% NXDOMAIN
            sources.append(
                {
                    "src": src,
                    "nxdomain_count": nx_count,
                    "total_queries": total_q,
                    "ratio": round(ratio, 3),
                    "is_suspicious": ratio > NXDOMAIN_RATIO_THRESHOLD,
                    **dns_observation_evidence(failures),
                }
            )

    return {
        "nxdomain_count": nxdomain_count,
        "nxdomain_ratio": round(nxdomain_ratio, 3),
        "is_suspicious": nxdomain_ratio > NXDOMAIN_RATIO_THRESHOLD,
        "sources": sources[:20],
    }


def analyze_query_velocity(records: list[DNSRecord]) -> list[dict[str, Any]]:
    """
    Detect high DNS query rates per source IP.

    Sustained high query rates may indicate DNS tunneling or enumeration. The
    rate is measured over at least ``QUERY_VELOCITY_MIN_WINDOW_SECONDS`` so that
    short bursts are not reported as sustained rates.

    Args:
        records: List of DNS records

    Returns:
        List of sources with high query velocity. ``duration_sec`` is the observed
        span, ``window_sec`` the span the rate was computed over.
    """
    if not records:
        return []

    # Group by source IP
    src_records: dict[str, list[DNSRecord]] = defaultdict(list)
    for r in records:
        src_records[r.src].append(r)

    results = []
    for src, queries in src_records.items():
        timed_queries = [record for record in queries if record.timed]
        timestamps = [record.ts for record in timed_queries]
        if len(timestamps) < 10:
            continue

        timestamps.sort()
        duration = timestamps[-1] - timestamps[0]
        if duration <= 0:
            continue

        # Rate over at least the minimum window, so a sub-second burst of a
        # dozen lookups is not extrapolated into a three-digit qps.
        window = max(duration, QUERY_VELOCITY_MIN_WINDOW_SECONDS)
        qps = len(timestamps) / window

        # Score based on query velocity
        score = 0.0
        if qps > QUERY_VELOCITY_THRESHOLD * 2:
            score = 0.8
        elif qps > QUERY_VELOCITY_THRESHOLD:
            score = 0.5
        elif qps > QUERY_VELOCITY_THRESHOLD / 2:
            score = 0.3
        else:
            continue

        results.append(
            {
                "src": src,
                "queries": len(timestamps),
                "duration_sec": round(duration, 1),
                "window_sec": round(window, 1),
                "qps": round(qps, 1),
                "score": score,
                "is_suspicious": qps > QUERY_VELOCITY_THRESHOLD,
                **dns_observation_evidence(timed_queries),
            }
        )

    results.sort(key=lambda x: x["qps"], reverse=True)
    return results[:20]


def _attach_dns_evidence(payload: dict[str, Any], records: list[DNSRecord]) -> dict[str, Any]:
    """Stamp Zeek uids onto one detection. Omit the key when none are usable."""
    payload.update(dns_observation_evidence(records))
    return payload


def parse_dns_log(df: pd.DataFrame) -> list[DNSRecord]:
    """
    Parse Zeek dns.log DataFrame into DNSRecord objects.

    Args:
        df: DataFrame from Zeek dns.log

    Returns:
        List of DNSRecord objects
    """
    records = []

    for row in df.to_dict(orient="records"):
        try:
            # Handle different column naming conventions; unset or non-finite ts stays untimed.
            parsed_ts = parse_zeek_timestamp(row.get("ts"))
            if parsed_ts is None:
                ts, timed = 0.0, False
            else:
                ts, timed = parsed_ts, True
            src = str(row.get("id.orig_h", row.get("id_orig_h", "")))
            dst = str(row.get("id.resp_h", row.get("id_resp_h", "")))
            query = str(row.get("query", ""))
            qtype = str(row.get("qtype_name", row.get("qtype", "")))
            rcode = str(row.get("rcode_name", row.get("rcode", "")))

            # Parse answers (may be list or comma-separated string)
            answers_raw = row.get("answers", [])
            if isinstance(answers_raw, str):
                answers = [a.strip() for a in answers_raw.split(",") if a.strip() and a != "-"]
            elif isinstance(answers_raw, list):
                answers = [str(a) for a in answers_raw if a and str(a) != "-"]
            else:
                answers = []

            # Parse TTLs
            ttls_raw = row.get("TTLs", row.get("ttls", []))
            ttls = []
            if isinstance(ttls_raw, str):
                ttls = [int(float(t)) for t in ttls_raw.split(",") if t.strip() and t != "-"]
            elif isinstance(ttls_raw, list):
                ttls = [int(float(t)) for t in ttls_raw if t and str(t) != "-"]

            if query and query != "-":
                records.append(
                    DNSRecord(
                        ts=ts,
                        src=src,
                        dst=dst,
                        query=query,
                        qtype=qtype,
                        rcode=rcode,
                        answers=answers,
                        ttls=ttls,
                        uid=clean_uid(row.get("uid")) or "",
                        timed=timed,
                    )
                )
        except (ValueError, TypeError) as e:
            logger.debug("Failed to parse DNS record: %s", e)
            continue

    return records


def analyze_dns(
    zeek_tables: dict[str, pd.DataFrame],
    features: dict[str, Any] | None = None,
    phase: PhaseHandle | None = None,
    *,
    profile: DetectionProfile | None = None,
) -> dict[str, Any]:
    """
    Comprehensive DNS analysis from Zeek logs.

    Args:
        zeek_tables: Dictionary of Zeek log DataFrames
        features: Unused; retained for backward compatibility. Must remain read-only —
            callers run this concurrently with other stages.
        phase: PhaseHandle for progress updates

    Returns:
        Dictionary with DNS analysis results
    """
    if phase and phase.should_skip():
        phase.done("DNS analysis skipped.")
        return {"skipped": True}

    if phase:
        phase.set(5, "Parsing DNS logs...")

    dns_df = zeek_tables.get("dns.log")
    if dns_df is None or dns_df.empty:
        if phase:
            phase.done("No DNS data available.")
        return {"error": "No DNS log data", "records": 0}

    # Parse records
    records = parse_dns_log(dns_df)
    if not records:
        if phase:
            phase.done("No valid DNS records found.")
        return {"error": "No valid DNS records", "records": 0}

    if phase:
        phase.set(20, f"Analyzing {len(records)} DNS records...")

    # Extract unique domains (with validation)
    all_domains = list({r.query for r in records if validate_domain(r.query)})

    # Group by base domain
    domain_groups: dict[str, list[str]] = defaultdict(list)
    for domain in all_domains:
        _, name, tld = split_registrable_domain(domain)
        if name and tld:
            domain_groups[registrable_domain(domain)].append(domain)

    # Analyze each domain
    dga_results = []
    tunneling_results = []
    fast_flux_results = []

    total_domains = len(all_domains)
    for i, domain in enumerate(all_domains):
        if phase and i % 50 == 0:
            pct = 20 + int((i / total_domains) * 50)
            phase.set(pct, f"Analyzing domain {i + 1}/{total_domains}...")

        # DGA detection
        dga = detect_dga(domain, profile=profile)
        if dga.score > (profile.get("dga_score_threshold") if profile else DGA_SCORE_THRESHOLD):
            dga_results.append(dga)

    if phase:
        phase.set(70, "Analyzing tunneling patterns...")

    # Pre-index DNS records by base domain to avoid O(N*M) scans
    domain_records_index: dict[str, list[DNSRecord]] = defaultdict(list)
    query_records_index: dict[str, list[DNSRecord]] = defaultdict(list)
    # (same registrable-domain helper as the grouping above, so the two agree).
    first_seen_by_query: dict[str, float] = {}
    for r in records:
        domain_records_index[registrable_domain(r.query)].append(r)
        query_records_index[r.query].append(r)
        if r.timed and (r.query not in first_seen_by_query or r.ts < first_seen_by_query[r.query]):
            first_seen_by_query[r.query] = r.ts

    # Tunneling detection (per base domain)
    for base_domain, subdomains in domain_groups.items():
        if len(subdomains) > (profile.get("dns_tunnel_min_subdomains") if profile else TUNNELING_MIN_SUBDOMAINS):
            pre_filtered = domain_records_index.get(base_domain, [])
            tunnel = detect_tunneling(records, base_domain, pre_filtered=pre_filtered, profile=profile)
            if tunnel.score > (profile.get("dns_tunnel_score_threshold") if profile else TUNNELING_SCORE_THRESHOLD):
                tunneling_results.append(tunnel)

    if phase:
        phase.set(85, "Analyzing fast flux patterns...")

    # Fast flux detection (top queried domains)
    domain_counts = Counter(r.query for r in records)
    top_domains = [d for d, _ in domain_counts.most_common(FAST_FLUX_TOP_DOMAINS)]

    for domain in top_domains:
        pre_filtered = domain_records_index.get(registrable_domain(domain), [])
        ff = detect_fast_flux(records, domain, pre_filtered=pre_filtered, profile=profile)
        if ff.score > (profile.get("fast_flux_score_threshold") if profile else FAST_FLUX_SCORE_THRESHOLD):
            fast_flux_results.append(ff)

    # Sort by score
    dga_results.sort(key=lambda x: x.score, reverse=True)
    tunneling_results.sort(key=lambda x: x.score, reverse=True)
    fast_flux_results.sort(key=lambda x: x.score, reverse=True)

    # Generate summary statistics
    query_types = Counter(r.qtype for r in records)
    response_codes = Counter(r.rcode for r in records if r.rcode and r.rcode != "-")
    top_queried = domain_counts.most_common(MAX_TOP_QUERIED)

    # Unique DNS servers
    dns_servers = list({r.dst for r in records})

    # NXDOMAIN analysis
    nxdomain_analysis = analyze_nxdomain(records)

    # Query velocity analysis
    query_velocity = analyze_query_velocity(records)

    # Build result
    record_times = [r.ts for r in records if r.timed]
    result: dict[str, Any] = {
        "total_records": len(records),
        # Observed capture span of the DNS records (epoch seconds), so consumers
        # can place findings in time without inventing timestamps.
        "first_record_ts": min(record_times) if record_times else None,
        "last_record_ts": max(record_times) if record_times else None,
        "unique_domains": len(all_domains),
        "unique_dns_servers": len(dns_servers),
        "dns_servers": dns_servers[:10],  # Top 10
        "query_types": dict(query_types),
        "response_codes": dict(response_codes),
        "top_queried": [{"domain": d, "count": c} for d, c in top_queried],
        "nxdomain_analysis": nxdomain_analysis,
        "query_velocity": query_velocity,
        "dga_detections": [
            _attach_dns_evidence(
                {
                    "domain": r.domain,
                    "score": r.score,
                    "entropy": r.entropy,
                    "consonant_ratio": r.consonant_ratio,
                    "digit_ratio": r.digit_ratio,
                    "length": r.length,
                    "is_dga": r.is_dga,
                    "reason": r.reason,
                    "analyzed_label": r.analyzed_label,
                    "normalized_entropy": r.normalized_entropy,
                    "first_seen": first_seen_by_query.get(r.domain),
                },
                query_records_index.get(r.domain, []),
            )
            for r in dga_results[:MAX_DGA_RESULTS]
        ],
        "tunneling_detections": [
            _attach_dns_evidence(
                {
                    "domain": r.domain,
                    "subdomain_count": r.subdomain_count,
                    "avg_subdomain_length": r.avg_subdomain_length,
                    "max_subdomain_length": r.max_subdomain_length,
                    "unique_subdomains": r.unique_subdomains,
                    "query_volume": r.query_volume,
                    "txt_record_ratio": r.txt_record_ratio,
                    "score": r.score,
                    "is_tunneling": r.is_tunneling,
                    "reason": r.reason,
                    "first_seen": r.first_seen,
                    "last_seen": r.last_seen,
                },
                domain_records_index.get(r.domain, []),
            )
            for r in tunneling_results[:MAX_TUNNELING_RESULTS]
        ],
        "fast_flux_detections": [
            _attach_dns_evidence(
                {
                    "domain": r.domain,
                    "unique_ips": r.unique_ips,
                    "ip_changes": r.ip_changes,
                    "min_ttl": r.min_ttl,
                    "avg_ttl": r.avg_ttl,
                    "time_window": r.time_window,
                    "score": r.score,
                    "is_fast_flux": r.is_fast_flux,
                    "reason": r.reason,
                    "first_seen": first_seen_by_query.get(r.domain),
                },
                query_records_index.get(r.domain, []),
            )
            for r in fast_flux_results[:MAX_FAST_FLUX_RESULTS]
        ],
        "high_risk_domains": [r.domain for r in dga_results if r.is_dga]
        + [r.domain for r in tunneling_results if r.is_tunneling]
        + [r.domain for r in fast_flux_results if r.is_fast_flux],
        "alerts": {
            "dga_count": sum(1 for r in dga_results if r.is_dga),
            "tunneling_count": sum(1 for r in tunneling_results if r.is_tunneling),
            "fast_flux_count": sum(1 for r in fast_flux_results if r.is_fast_flux),
            "nxdomain_suspicious": nxdomain_analysis.get("is_suspicious", False),
            "nxdomain_ratio": nxdomain_analysis.get("nxdomain_ratio", 0),
            "high_velocity_sources": sum(1 for v in query_velocity if v.get("is_suspicious")),
        },
    }

    if phase:
        alerts = result["alerts"]
        alert_msg = []
        if alerts["dga_count"]:
            alert_msg.append(f"{alerts['dga_count']} DGA")
        if alerts["tunneling_count"]:
            alert_msg.append(f"{alerts['tunneling_count']} tunneling")
        if alerts["fast_flux_count"]:
            alert_msg.append(f"{alerts['fast_flux_count']} fast-flux")
        if alerts.get("nxdomain_suspicious"):
            alert_msg.append(f"NXDOMAIN {alerts['nxdomain_ratio']:.0%}")
        if alerts.get("high_velocity_sources"):
            alert_msg.append(f"{alerts['high_velocity_sources']} high-velocity")

        summary = f"Analyzed {len(records)} DNS records, {len(all_domains)} domains."
        if alert_msg:
            summary += f" Alerts: {', '.join(alert_msg)}."
        phase.done(summary)

    return result
