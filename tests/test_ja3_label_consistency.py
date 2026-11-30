"""JA3 family labels have one source: app.pipeline.ja3.

attack_mapping used to carry a second hash table that disagreed (Emotet / TrickBot
for hashes the Salesforce JA3 notes attribute to the Windows socket shared by
Cobalt Strike and Metasploit).
"""

from __future__ import annotations

from app.pipeline.ja3 import KNOWN_JA3_FINGERPRINTS, lookup_ja3
from app.threat_intel.attack_mapping import ATTACKMapper

# Salesforce JA3/JA3S notes: Windows 10 socket ClientHello, used by both
# Cobalt Strike Beacon and Metasploit Meterpreter (and by legitimate Windows apps).
# https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/
SHARED_WINDOWS_SOCKET = "shared by Cobalt Strike and Metasploit"
SHARED_HASHES = (
    "72a589da586844d7f0818ce684948eea",  # to an IP address
    "a0e9f5d64349fb13191bc781f81f42e1",  # to a domain name
)
CHROME = "9a35e493f961ac377f948690b5334a9c"
TRICKBOT = "6734f37431670b3ab4292b8f60f29984"


def _evidence(features_ja3: list) -> list[str]:
    techniques = ATTACKMapper()._check_ja3_from_features({"artifacts": {"ja3": features_ja3}})
    return [item for technique in techniques for item in technique.evidence]


def test_disputed_hashes_are_labeled_as_shared_not_a_single_family():
    for digest in SHARED_HASHES:
        info = lookup_ja3(digest)
        assert info is not None
        assert info["client"] == SHARED_WINDOWS_SOCKET
        assert "Emotet" not in info["client"]
        assert "TrickBot" not in info["client"] and "Trickbot" not in info["client"]
        evidence = _evidence([digest])
        assert evidence == [f"Known malware JA3 fingerprint detected: {SHARED_WINDOWS_SOCKET}"]


def test_every_malware_ja3_known_to_attack_mapping_uses_the_ja3_label():
    malware = {digest: info for digest, info in KNOWN_JA3_FINGERPRINTS.items() if info.get("malware")}
    assert TRICKBOT in malware  # present in ja3.py, absent from the old two-row table
    for digest, info in malware.items():
        evidence = _evidence([digest])
        assert evidence == [f"Known malware JA3 fingerprint detected: {info['client']}"], digest
        evidence_from_dict = _evidence([{"hash": digest}])
        assert evidence_from_dict == evidence


def test_benign_ja3_is_not_called_malware():
    assert KNOWN_JA3_FINGERPRINTS[CHROME]["malware"] is False
    assert _evidence([CHROME]) == []
