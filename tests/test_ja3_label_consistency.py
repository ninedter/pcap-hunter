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
        assert info["malware"] is False
        assert _evidence([digest]) == []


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


# Hashes below are fixed from Salesforce's JA3/JA3S post, not read back out of
# KNOWN_JA3_FINGERPRINTS. https://engineering.salesforce.com/tls-fingerprinting-with-ja3-and-ja3s-247362855967/
TOR_CLIENT = "e7d705a3286e19ea42f587b344ee6865"
TOR_SERVER = "a95ca7eab4d47d051a5cd4fb7b6005dc"
CHROME_CLIENT = "9a35e493f961ac377f948690b5334a9c"
FIREFOX_CLIENT = "1cdbbb23088506bec06997ea951cc411"
# Windows 10 socket ClientHello to a domain. Legitimate Windows apps, including
# update clients, share it with Cobalt Strike and Metasploit.
WINDOWS_UPDATE_STYLE = "a0e9f5d64349fb13191bc781f81f42e1"
COBALT_STRIKE_JA3S = "b742b407517bac9536a77a7b0fee28e9"
METASPLOIT_JA3S = "70999de61602be74d4b25185843bd18e"


def _techniques(features_ja3: list):
    return ATTACKMapper()._check_ja3_from_features({"artifacts": {"ja3": features_ja3}})


def test_tor_client_hash_is_not_a_malware_technique():
    info = lookup_ja3(TOR_CLIENT)
    assert info is not None
    assert info["malware"] is False
    assert "tor" in info["client"].lower()
    assert _techniques([TOR_CLIENT]) == []
    assert _techniques([{"hash": TOR_CLIENT, "ja3s": TOR_SERVER}]) == []


def test_shared_windows_socket_alone_does_not_create_a_c2_technique():
    for digest in SHARED_HASHES:
        info = lookup_ja3(digest)
        assert info is not None
        assert info["malware"] is False
        assert _techniques([digest]) == []
        assert _techniques([{"hash": digest}]) == []


def test_shared_windows_socket_with_matching_ja3s_maps_a_technique():
    cobalt = _techniques([{"hash": SHARED_HASHES[0], "ja3s": COBALT_STRIKE_JA3S}])
    assert [item.technique_id for item in cobalt] == ["T1071.001"]
    assert "Cobalt Strike" in cobalt[0].evidence[0]
    assert "Metasploit" not in cobalt[0].evidence[0]

    metasploit = _techniques([{"hash": WINDOWS_UPDATE_STYLE, "ja3s": METASPLOIT_JA3S}])
    assert [item.technique_id for item in metasploit] == ["T1071.001"]
    assert "Metasploit" in metasploit[0].evidence[0]
    assert "Cobalt Strike" not in metasploit[0].evidence[0]

    unrelated = "ab" * 16
    assert _techniques([{"hash": SHARED_HASHES[0], "ja3s": unrelated}]) == []


def test_known_benign_clients_do_not_create_c2_techniques():
    """Negative cases are hardcoded. They do not consult the fingerprint table."""
    benign = {
        TOR_CLIENT: "Tor",
        CHROME_CLIENT: "Chrome",
        FIREFOX_CLIENT: "Firefox",
        WINDOWS_UPDATE_STYLE: "Windows update style",
    }
    for digest, label in benign.items():
        assert _techniques([digest]) == [], label
        assert _techniques([{"hash": digest, "ja3s": TOR_SERVER}]) == [], label


def test_cobalt_strike_server_ja3s_is_not_a_client_malware_hash():
    assert _techniques([COBALT_STRIKE_JA3S]) == []


# Windows Schannel ClientHello shared by Wden, curl --ssl-no-revoke, and
# Invoke-WebRequest. NETRESEC also saw it on legitimate Windows applications.
# https://www.lkoskela.fi/blog/2023-09-02-wden-windows-503/
# https://www.netresec.com/?page=Blog&month=2021-04&post=Analysing-a-malware-PCAP-with-IcedID-and-Cobalt-Strike-traff
SCHANNEL_SHARED_WITH_CURL = "3b5074b1b5d032e5620f69f9f700ff0e"


def test_schannel_hash_shared_with_legitimate_clients_is_not_standalone_malware():
    """The bare hash must not become an ATT&CK technique. It is not unique to Emotet."""
    info = lookup_ja3(SCHANNEL_SHARED_WITH_CURL)
    assert info is not None
    assert info["malware"] is False
    assert info.get("ambiguous") is True
    assert "emotet" not in info["client"].lower()
    assert _techniques([SCHANNEL_SHARED_WITH_CURL]) == []
    assert _techniques([{"hash": SCHANNEL_SHARED_WITH_CURL}]) == []
    assert _techniques([{"hash": SCHANNEL_SHARED_WITH_CURL, "ja3s": "ab" * 16}]) == []
