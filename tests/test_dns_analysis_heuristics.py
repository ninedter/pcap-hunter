"""Regression tests for the DNS detection heuristics.

Covers the registrable-domain helper shared by grouping and indexing, DGA
scoring of the right label with length-normalised entropy, tunneling under
multi-part public suffixes, fast-flux counting across responses, and the query
velocity observation window.
"""

from __future__ import annotations

import math

import pandas as pd
import pytest

from app.pipeline.dns_analysis import (
    DNSRecord,
    analyze_dns,
    analyze_query_velocity,
    calculate_entropy,
    detect_dga,
    detect_fast_flux,
    detect_tunneling,
    extract_domain_parts,
    normalized_entropy,
    registrable_domain,
    split_registrable_domain,
)

RANDOM_NAMES = [
    "xkqjzvbnmwpl.com",
    "www.xkqjzvbnmwpl.com",
    "qwrtzpsdfg.co.uk",
    "gfhtrwqzxpbvn.info",
    "lkjhgfdsazxcvbnm.net",
    "a3f9c1e7b2d84f60.biz",
    "zx9kq2vw7jp4mt.org",
]

BENIGN_NAMES = [
    "google.com",
    "www.google.com",
    "microsoft.com",
    "login.microsoftonline.com",
    "cloudflare.com",
    "wikipedia.org",
    "en.wikipedia.org",
    "my-awesome-company-website.com",
    "international-business-machines.com",
    "northwestern-mutual-insurance.com",
    "best-pizza-in-new-york-city.com",
    # CDN / SaaS hostnames with hex or numbered ids
    "d1a2b3c4e5f6a7.cloudfront.net",
    "a1b2c3d4e5f6.cdn.example.com",
    "8f3a9c2b1d7e.img.examplecdn.com",
    "e4578.dscb.akamaiedge.net",
    "r3---sn-ab5l6nzr.googlevideo.com",
    "ec2-52-1-2-3.compute-1.amazonaws.com",
    "scontent-lax3-1.xx.fbcdn.net",
]


def _dns_log(rows: list[dict]) -> pd.DataFrame:
    """Build a dns.log frame with the columns Zeek emits."""
    return pd.DataFrame(
        [
            {
                "ts": r["ts"],
                "id.orig_h": r.get("src", "192.168.1.50"),
                "id.resp_h": "192.168.1.1",
                "query": r["query"],
                "qtype_name": r.get("qtype", "A"),
                "rcode_name": "NOERROR",
                "answers": r.get("answers", "-"),
                "TTLs": r.get("ttls", "-"),
            }
            for r in rows
        ]
    )


class TestRegistrableDomain:
    """One helper decides the base domain for grouping AND indexing."""

    @pytest.mark.parametrize(
        ("fqdn", "expected"),
        [
            ("x.example.co.uk", "example.co.uk"),
            ("a.b.shop.com.au", "shop.com.au"),
            ("mail.corp.co.jp", "corp.co.jp"),
            ("www.loja.com.br", "loja.com.br"),
            ("api.site.com.tw", "site.com.tw"),
            ("www.example.com", "example.com"),
            ("EXAMPLE.COM.", "example.com"),
        ],
    )
    def test_multi_part_and_plain_suffixes(self, fqdn, expected):
        assert registrable_domain(fqdn) == expected

    @pytest.mark.parametrize(
        ("fqdn", "expected"),
        [
            # Short second-level names are registrable domains, not public suffixes
            ("www.abc.com", "abc.com"),
            ("links.t.co", "t.co"),
            ("go.bit.ly", "bit.ly"),
            ("api.x.com", "x.com"),
            ("a.b.c.fb.me", "fb.me"),
        ],
    )
    def test_short_names_are_not_treated_as_tlds(self, fqdn, expected):
        assert registrable_domain(fqdn) == expected

    def test_split_returns_subdomain_name_suffix(self):
        assert split_registrable_domain("a.b.example.co.uk") == ("a.b", "example", "co.uk")
        assert split_registrable_domain("www.abc.com") == ("www", "abc", "com")
        assert split_registrable_domain("localhost") == ("", "localhost", "")
        # A bare public suffix has no registrable label above it
        assert split_registrable_domain("co.uk") == ("", "co", "uk")

    def test_extract_domain_parts_is_the_same_helper(self):
        for name in ("x.example.co.uk", "links.t.co", "www.abc.com", "example.com"):
            assert extract_domain_parts(name) == split_registrable_domain(name)


class TestDGAScoring:
    def test_registrable_label_is_scored_not_www(self):
        result = detect_dga("www.xkqjzvbnmwpl.com")
        assert result.analyzed_label == "xkqjzvbnmwpl"
        assert result.length == len("xkqjzvbnmwpl")
        assert result.is_dga is True
        # Same verdict with or without the host label
        assert result.score == detect_dga("xkqjzvbnmwpl.com").score

    def test_normalized_entropy_is_reachable_for_short_labels(self):
        label = "xkqjzvbnmwpl"  # 12 distinct characters
        # Raw entropy is capped by log2(len) and can never exceed 4.0 here...
        assert calculate_entropy(label) == pytest.approx(math.log2(12))
        assert calculate_entropy(label) < 4.0
        # ...while the normalised value saturates
        assert normalized_entropy(label) == pytest.approx(1.0)
        assert normalized_entropy("aaaaaaaa") == 0.0
        assert normalized_entropy("") == 0.0
        assert "high entropy" in detect_dga(f"{label}.com").reason

    @pytest.mark.parametrize("domain", RANDOM_NAMES)
    def test_random_names_are_flagged(self, domain):
        result = detect_dga(domain)
        assert result.is_dga is True, f"{domain}: {result.score} ({result.reason})"

    @pytest.mark.parametrize("domain", BENIGN_NAMES)
    def test_benign_names_are_not_listed(self, domain):
        result = detect_dga(domain)
        # Below the *listing* threshold, not merely below the confirmation one
        assert result.score <= 0.3, f"{domain}: {result.score} ({result.reason})"
        assert result.is_dga is False

    def test_random_subdomain_scores_lower_than_random_registrable_label(self):
        sub = detect_dga("xkqjzvbnmwpl.duckdns.org")
        reg = detect_dga("xkqjzvbnmwpl.org")
        assert sub.analyzed_label == "xkqjzvbnmwpl"
        assert "subdomain label" in sub.reason
        assert 0.3 < sub.score < reg.score

    def test_multi_part_suffix_scores_registrable_label(self):
        result = detect_dga("www.qwrtzpsdfg.co.uk")
        assert result.analyzed_label == "qwrtzpsdfg"
        assert result.is_dga is True

    def test_analyze_dns_emits_new_dga_keys(self):
        rows = [{"ts": 1700000000.0 + i, "query": d} for i, d in enumerate(["www.xkqjzvbnmwpl.com", "google.com"])]
        result = analyze_dns({"dns.log": _dns_log(rows)})
        detections = {d["domain"]: d for d in result["dga_detections"]}
        assert "google.com" not in detections
        hit = detections["www.xkqjzvbnmwpl.com"]
        assert hit["is_dga"] is True
        assert hit["analyzed_label"] == "xkqjzvbnmwpl"
        assert hit["normalized_entropy"] == pytest.approx(1.0)
        assert hit["first_seen"] == 1700000000.0
        assert result["alerts"]["dga_count"] == 1
        assert result["first_record_ts"] == 1700000000.0


class TestMissingQueryTimes:
    """A dns.log row without ``ts`` has no time; the parser's placeholder never becomes one."""

    @staticmethod
    def _untimed(rows: list[dict]) -> pd.DataFrame:
        return _dns_log(rows).drop(columns=["ts"]).assign(uid=[f"C{i}abc" for i in range(len(rows))])

    def test_detections_and_evidence_from_untimed_rows_carry_no_time(self):
        rows = [{"ts": None, "query": "www.xkqjzvbnmwpl.com"}, {"ts": None, "query": "google.com"}]
        result = analyze_dns({"dns.log": self._untimed(rows)})
        hit = {d["domain"]: d for d in result["dga_detections"]}["www.xkqjzvbnmwpl.com"]
        assert hit["first_seen"] is None
        assert result["first_record_ts"] is None and result["last_record_ts"] is None
        assert [ref["t0"] for ref in hit["evidence"]] == [None]

    def test_untimed_tunnel_rows_leave_its_bounds_unset(self):
        rows = TestTunnelingGrouping._tunnel_rows("abc.com")
        hit = {d["domain"]: d for d in analyze_dns({"dns.log": self._untimed(rows)})["tunneling_detections"]}["abc.com"]
        assert hit["first_seen"] is None and hit["last_seen"] is None

    def test_an_explicit_zero_time_is_kept(self):
        result = analyze_dns({"dns.log": _dns_log([{"ts": 0.0, "query": "www.xkqjzvbnmwpl.com"}])})
        assert result["dga_detections"][0]["first_seen"] == 0.0
        assert result["first_record_ts"] == 0.0

    def test_verbatim_zeek_tsv_all_null_ts_keeps_records_as_untimed(self, tmp_path):
        from app.pipeline.zeek import load_zeek_any

        tsv_header = (
            "#separator \\x09\n"
            "#set_separator\t,\n"
            "#empty_field\t(empty)\n"
            "#unset_field\t-\n"
            "#path\tdns\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\t"
            "query\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\t"
            "answers\tTTLs\trejected\n"
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\tstring\tcount\tstring\t"
            "count\tstring\tcount\tstring\tbool\tbool\tbool\tbool\tcount\tvector[string]\tvector[interval]\tbool\n"
        )
        rows = [
            "-\tCdns01\t192.168.1.50\t54321\t8.8.8.8\t53\tudp\t1001\t-\twww.xkqjzvbnmwpl.com\t1\tC_INTERNET\t1\tA\t3\tNXDOMAIN\tF\tF\tT\tT\t0\t-\t-\tF",
            "-\tCdns02\t192.168.1.50\t54322\t8.8.8.8\t53\tudp\t1002\t-\tgoogle.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t142.250.80.46\t300.000000\tF",
            "-\tCdns03\t192.168.1.50\t54323\t8.8.8.8\t53\tudp\t1003\t-\tgoogle.com\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t142.250.80.46\t300.000000\tF",
        ]
        # Tunneling (6 unique long TXT subdomains)
        rows.extend(
            f"-\tCtun{i:02d}\t192.168.1.50\t5440{i}\t8.8.8.8\t53\tudp\t{1100 + i}\t-\t"
            f"{i:04d}aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGE{i:04d}.tunnel.example\t"
            "1\tC_INTERNET\t16\tTXT\t0\tNOERROR\tF\tF\tT\tT\t0\t-\t-\tF"
            for i in range(6)
        )
        # Fast-flux (12 unique IPs with low TTL)
        rows.extend(
            f"-\tCflux{i:02d}\t192.168.1.50\t5450{i}\t8.8.8.8\t53\tudp\t{1200 + i}\t-\t"
            f"flux.example\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.{i + 1}\t30.000000\tF"
            for i in range(12)
        )

        log_path = tmp_path / "dns.log"
        log_path.write_text(tsv_header + "\n".join(rows) + "\n", encoding="utf-8")
        df = load_zeek_any(str(log_path))

        from app.pipeline.dns_analysis import parse_dns_log

        parsed = parse_dns_log(df)
        assert len(parsed) == len(rows)
        assert all(r.timed is False and r.ts == 0.0 for r in parsed)

        result = analyze_dns({"dns.log": df})
        assert result["total_records"] == len(rows)
        assert result["first_record_ts"] is None
        assert result["last_record_ts"] is None
        assert result["top_queried"][0] == {"domain": "flux.example", "count": 12}
        assert result["nxdomain_analysis"]["nxdomain_count"] == 1
        assert result["query_velocity"] == []

        dga_hit = {d["domain"]: d for d in result["dga_detections"]}["www.xkqjzvbnmwpl.com"]
        assert dga_hit["is_dga"] is True
        assert dga_hit["first_seen"] is None
        assert dga_hit["evidence"][0]["t0"] is None

        tun_hit = {d["domain"]: d for d in result["tunneling_detections"]}["tunnel.example"]
        assert tun_hit["is_tunneling"] is True
        assert tun_hit["first_seen"] is None
        assert tun_hit["last_seen"] is None

        flux_hit = {d["domain"]: d for d in result["fast_flux_detections"]}["flux.example"]
        assert flux_hit["unique_ips"] == 12
        assert flux_hit["time_window"] == 0
        assert flux_hit["first_seen"] is None

    def test_verbatim_zeek_json_all_null_ts_keeps_records_as_untimed(self, tmp_path):
        import json

        from app.pipeline.dns_analysis import parse_dns_log
        from app.pipeline.zeek import load_zeek_any

        def jrow(uid, query, *, qtype="A", rcode="NOERROR", answers=None, ttls=None):
            obj = {
                "ts": None,
                "uid": uid,
                "id.orig_h": "192.168.1.50",
                "id.orig_p": 54321,
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 53,
                "proto": "udp",
                "trans_id": 1234,
                "query": query,
                "qclass": 1,
                "qclass_name": "C_INTERNET",
                "qtype": 16 if qtype == "TXT" else 1,
                "qtype_name": qtype,
                "rcode": 3 if rcode == "NXDOMAIN" else 0,
                "rcode_name": rcode,
                "AA": False,
                "TC": False,
                "RD": True,
                "RA": True,
                "Z": 0,
                "rejected": False,
            }
            if answers is not None:
                obj["answers"] = answers
            if ttls is not None:
                obj["TTLs"] = ttls
            return json.dumps(obj)

        lines = [
            jrow("Cdns01", "www.xkqjzvbnmwpl.com", rcode="NXDOMAIN"),
            jrow("Cdns02", "google.com", answers=["142.250.80.46"], ttls=[300.0]),
            jrow("Cdns03", "google.com", answers=["142.250.80.46"], ttls=[300.0]),
        ]
        lines.extend(
            jrow(
                f"Ctun{i:02d}",
                f"{i:04d}aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGE{i:04d}.tunnel.example",
                qtype="TXT",
            )
            for i in range(6)
        )
        lines.extend(
            jrow(f"Cflux{i:02d}", "flux.example", answers=[f"198.51.100.{i + 1}"], ttls=[30.0]) for i in range(12)
        )

        log_path = tmp_path / "dns.log"
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        df = load_zeek_any(str(log_path))

        parsed = parse_dns_log(df)
        assert len(parsed) == len(lines)
        assert all(r.timed is False and r.ts == 0.0 for r in parsed)

        result = analyze_dns({"dns.log": df})
        assert result["total_records"] == len(lines)
        assert result["first_record_ts"] is None
        assert result["last_record_ts"] is None
        assert result["top_queried"][0] == {"domain": "flux.example", "count": 12}
        assert result["nxdomain_analysis"]["nxdomain_count"] == 1
        assert result["query_velocity"] == []

        dga_hit = {d["domain"]: d for d in result["dga_detections"]}["www.xkqjzvbnmwpl.com"]
        assert dga_hit["first_seen"] is None
        assert dga_hit["evidence"][0]["t0"] is None

        tun_hit = {d["domain"]: d for d in result["tunneling_detections"]}["tunnel.example"]
        assert tun_hit["first_seen"] is None and tun_hit["last_seen"] is None

        flux_hit = {d["domain"]: d for d in result["fast_flux_detections"]}["flux.example"]
        assert flux_hit["unique_ips"] == 12
        assert flux_hit["time_window"] == 0
        assert flux_hit["first_seen"] is None

    def test_mixed_timed_and_untimed_zeek_json_keeps_time_measures_clean(self, tmp_path):
        import json

        from app.pipeline.dns_analysis import parse_dns_log
        from app.pipeline.zeek import load_zeek_any

        lines = []
        # 2 timed fast-flux responses 10s apart + 10 untimed responses for same domain
        for i in range(12):
            ts_val = 1700000000.0 + i * 10.0 if i < 2 else None
            lines.append(
                json.dumps(
                    {
                        "ts": ts_val,
                        "uid": f"Cmix{i:02d}",
                        "id.orig_h": "192.168.1.50",
                        "id.orig_p": 54321,
                        "id.resp_h": "8.8.8.8",
                        "id.resp_p": 53,
                        "proto": "udp",
                        "query": "flux.example",
                        "qtype_name": "A",
                        "rcode_name": "NOERROR",
                        "answers": [f"198.51.100.{i + 1}"],
                        "TTLs": [30.0],
                    }
                )
            )
        log_path = tmp_path / "dns.log"
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        df = load_zeek_any(str(log_path))

        parsed = parse_dns_log(df)
        assert len(parsed) == 12
        assert sum(1 for r in parsed if r.timed) == 2
        assert all(r.ts == 0.0 for r in parsed if not r.timed)

        result = analyze_dns({"dns.log": df})
        assert result["first_record_ts"] == 1700000000.0
        assert result["last_record_ts"] == 1700000010.0
        assert result["query_velocity"] == []  # Only 2 timed records (< 10)
        flux_hit = {d["domain"]: d for d in result["fast_flux_detections"]}["flux.example"]
        assert flux_hit["unique_ips"] == 12
        assert flux_hit["ip_changes"] == 11
        assert flux_hit["time_window"] == 10.0
        assert flux_hit["first_seen"] == 1700000000.0
        assert "frequent IP changes (6.0/min)" in flux_hit["reason"]

    def test_mixed_untimed_ips_do_not_inflate_fast_flux_change_rate(self):
        # 2 timed A responses 60 s apart with the same IP, plus 10 untimed responses with new IPs.
        records = [
            DNSRecord(
                ts=1700000000.0,
                src="192.168.1.50",
                dst="8.8.8.8",
                query="flux.example",
                qtype="A",
                answers=["198.51.100.1"],
                ttls=[300],
            ),
            DNSRecord(
                ts=1700000060.0,
                src="192.168.1.50",
                dst="8.8.8.8",
                query="flux.example",
                qtype="A",
                answers=["198.51.100.1"],
                ttls=[300],
            ),
        ]
        records.extend(
            DNSRecord(
                ts=0.0,
                src="192.168.1.50",
                dst="8.8.8.8",
                query="flux.example",
                qtype="A",
                answers=[f"198.51.100.{i + 2}"],
                ttls=[300],
                timed=False,
            )
            for i in range(10)
        )
        ff = detect_fast_flux(records, "flux.example")
        assert ff.unique_ips == 11
        assert ff.ip_changes == 10
        assert ff.time_window == 60.0
        assert "frequent IP changes" not in ff.reason
        assert ff.score == pytest.approx(0.3)
        assert ff.is_fast_flux is False

    def test_late_novelty_uses_timed_sets_when_enough_or_file_order_otherwise(self):
        # 8 timed responses forming a stable pool + 4 untimed responses at the start with new IPs.
        # Timed sets >= STABLE_POOL_MIN_RESPONSES -> late novelty sees only the stable timed pool (0.00).
        untimed_early = [
            DNSRecord(
                ts=0.0,
                src="192.168.1.50",
                dst="8.8.8.8",
                query="cdn.example",
                qtype="A",
                answers=[f"203.0.113.{i + 1}"],
                ttls=[300],
                timed=False,
            )
            for i in range(4)
        ]
        timed_stable = [
            DNSRecord(
                ts=1700000000.0 + i * 60.0,
                src="192.168.1.50",
                dst="8.8.8.8",
                query="cdn.example",
                qtype="A",
                answers=[f"198.51.100.{(i % 2) + 1}"],
                ttls=[300],
            )
            for i in range(8)
        ]
        ff_timed_pool = detect_fast_flux(untimed_early + timed_stable, "cdn.example")
        assert "stable address pool (late novelty 0.00)" in ff_timed_pool.reason

        # Fewer than 8 timed responses -> late novelty uses file order (untimed early + 4 timed stable).
        ff_file_order = detect_fast_flux(timed_stable[:4] + untimed_early, "cdn.example")
        assert "stable address pool" not in ff_file_order.reason

    def test_verbatim_zeek_json_omitted_ts_and_mixed_tsv(self, tmp_path):
        from app.pipeline.dns_analysis import parse_dns_log
        from app.pipeline.zeek import load_zeek_any

        # Real Zeek JSON omits unset fields rather than writing "ts": null.
        raw_json_lines = [
            '{"uid":"Cno01","id.orig_h":"192.168.1.50","id.orig_p":54321,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"www.xkqjzvbnmwpl.com","qtype_name":"A","rcode_name":"NXDOMAIN"}',
            '{"uid":"Cno02","id.orig_h":"192.168.1.50","id.orig_p":54322,"id.resp_h":"8.8.8.8","id.resp_p":53,"proto":"udp","query":"example.com","qtype_name":"A","rcode_name":"NOERROR","answers":["93.184.216.34"],"TTLs":[300.0]}',
        ]
        json_path = tmp_path / "dns_json.log"
        json_path.write_text("\n".join(raw_json_lines) + "\n", encoding="utf-8")
        json_df = load_zeek_any(str(json_path))
        json_parsed = parse_dns_log(json_df)
        assert len(json_parsed) == 2
        assert all(not r.timed and r.ts == 0.0 for r in json_parsed)
        json_result = analyze_dns({"dns.log": json_df})
        assert json_result["first_record_ts"] is None
        assert json_result["dga_detections"][0]["domain"] == "www.xkqjzvbnmwpl.com"
        assert json_result["dga_detections"][0]["first_seen"] is None

        # Verbatim Zeek TSV mixing "-" and numeric timestamps.
        tsv_header = (
            "#separator \\x09\n"
            "#set_separator\t,\n"
            "#empty_field\t(empty)\n"
            "#unset_field\t-\n"
            "#path\tdns\n"
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\ttrans_id\trtt\t"
            "query\tqclass\tqclass_name\tqtype\tqtype_name\trcode\trcode_name\tAA\tTC\tRD\tRA\tZ\t"
            "answers\tTTLs\trejected\n"
            "#types\ttime\tstring\taddr\tport\taddr\tport\tenum\tcount\tinterval\tstring\tcount\tstring\t"
            "count\tstring\tcount\tstring\tbool\tbool\tbool\tbool\tcount\tvector[string]\tvector[interval]\tbool\n"
        )
        tsv_rows = [
            "1700000000.000000\tCtsv01\t192.168.1.50\t54321\t8.8.8.8\t53\tudp\t1001\t-\tflux.example\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.1\t300.000000\tF",
            "1700000060.000000\tCtsv02\t192.168.1.50\t54322\t8.8.8.8\t53\tudp\t1002\t-\tflux.example\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.1\t300.000000\tF",
        ]
        tsv_rows.extend(
            f"-\tCtsvU{i:02d}\t192.168.1.50\t544{i:02d}\t8.8.8.8\t53\tudp\t{1100 + i}\t-\t"
            f"flux.example\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t198.51.100.{i + 2}\t300.000000\tF"
            for i in range(10)
        )
        tsv_path = tmp_path / "dns_tsv.log"
        tsv_path.write_text(tsv_header + "\n".join(tsv_rows) + "\n", encoding="utf-8")
        tsv_df = load_zeek_any(str(tsv_path))
        tsv_parsed = parse_dns_log(tsv_df)
        assert len(tsv_parsed) == 12
        assert sum(1 for r in tsv_parsed if r.timed) == 2
        tsv_result = analyze_dns({"dns.log": tsv_df})
        assert tsv_result["first_record_ts"] == 1700000000.0
        assert tsv_result["last_record_ts"] == 1700000060.0
        flux_hit = {d["domain"]: d for d in tsv_result["fast_flux_detections"]}["flux.example"]
        assert flux_hit["unique_ips"] == 11
        assert flux_hit["ip_changes"] == 10
        assert flux_hit["time_window"] == 60.0
        assert "frequent IP changes" not in flux_hit["reason"]
        assert flux_hit["score"] == pytest.approx(0.3)
        assert flux_hit["is_fast_flux"] is False


class TestTunnelingGrouping:
    @staticmethod
    def _tunnel_rows(base: str, count: int = 150) -> list[dict]:
        return [
            {
                "ts": 1700000000.0 + i,
                "query": f"{i:04d}aGVsbG8gd29ybGQgdGhpcyBpcyBlbmNvZGVkIGRhdGE{i:04d}.{base}",
                "qtype": "TXT",
            }
            for i in range(count)
        ]

    @pytest.mark.parametrize("base", ["example.co.uk", "payload.com.au", "abc.com", "t.co", "x.com"])
    def test_tunneling_detected_under_multi_part_and_short_bases(self, base):
        result = analyze_dns({"dns.log": _dns_log(self._tunnel_rows(base))})
        detections = {d["domain"]: d for d in result["tunneling_detections"]}
        assert base in detections, f"grouping and index disagreed for {base}: {list(detections)}"
        hit = detections[base]
        assert hit["reason"] != "no data"
        assert hit["query_volume"] == 150
        assert hit["unique_subdomains"] == 150
        assert hit["is_tunneling"] is True
        assert hit["first_seen"] == 1700000000.0
        assert hit["last_seen"] == 1700000149.0
        assert result["alerts"]["tunneling_count"] == 1

    def test_suffix_match_respects_label_boundary(self):
        records = [
            DNSRecord(ts=1.0, src="10.0.0.5", dst="10.0.0.1", query="a.example.com", qtype="A"),
            DNSRecord(ts=2.0, src="10.0.0.5", dst="10.0.0.1", query="a.notexample.com", qtype="A"),
        ]
        result = detect_tunneling(records, "example.com")
        assert result.query_volume == 1
        assert result.unique_subdomains == 1


class TestFastFlux:
    @staticmethod
    def _answer(ts: float, ips: list[str], domain: str = "flux.example.net", ttl: int = 30) -> DNSRecord:
        return DNSRecord(
            ts=ts, src="10.0.0.5", dst="10.0.0.1", query=domain, qtype="A", answers=ips, ttls=[ttl] * len(ips)
        )

    def test_round_robin_reordering_is_not_a_change(self):
        pool = ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"]
        records = [self._answer(float(i * 10), pool[i % 4 :] + pool[: i % 4]) for i in range(12)]
        result = detect_fast_flux(records, "flux.example.net")
        assert result.unique_ips == 4
        assert result.ip_changes == 0
        assert result.is_fast_flux is False

    def test_single_large_answer_counts_no_changes(self):
        result = detect_fast_flux(
            [self._answer(1.0, [f"198.51.100.{i}" for i in range(1, 13)])],
            "flux.example.net",
        )
        assert result.unique_ips == 12
        assert result.ip_changes == 0

    def test_new_addresses_across_responses_are_changes(self):
        records = [self._answer(float(i * 5), [f"203.0.113.{i * 2 + 1}", f"203.0.113.{i * 2 + 2}"]) for i in range(10)]
        result = detect_fast_flux(records, "flux.example.net")
        assert result.unique_ips == 20
        assert result.ip_changes == 9
        assert result.is_fast_flux is True

    def test_cdn_whitelist_applies(self):
        def build(domain):
            return [
                self._answer(float(i * 5), [f"203.0.113.{i * 2 + 1}", f"203.0.113.{i * 2 + 2}"], domain)
                for i in range(10)
            ]

        cdn = detect_fast_flux(build("d111abcdef8.cloudfront.net"), "d111abcdef8.cloudfront.net")
        other = detect_fast_flux(build("flux.example.net"), "flux.example.net")
        assert other.is_fast_flux is True
        assert cdn.is_fast_flux is False
        assert cdn.score < other.score
        assert "whitelisted" in cdn.reason


class TestQueryVelocityWindow:
    def test_sub_second_burst_is_not_a_sustained_rate(self):
        # 10 queries in 0.09 s used to be reported as ~110 qps
        records = [
            DNSRecord(ts=1700000000.0 + i * 0.01, src="10.0.0.5", dst="10.0.0.1", query=f"h{i}.example.com", qtype="A")
            for i in range(10)
        ]
        assert analyze_query_velocity(records) == []

    def test_sustained_rate_is_flagged_and_reports_window(self):
        records = [
            DNSRecord(ts=1700000000.0 + i * 0.01, src="10.0.0.5", dst="10.0.0.1", query=f"h{i}.example.com", qtype="A")
            for i in range(2000)
        ]
        result = analyze_query_velocity(records)
        assert len(result) == 1
        assert result[0]["is_suspicious"] is True
        assert result[0]["qps"] == pytest.approx(100, rel=0.01)
        assert result[0]["window_sec"] == pytest.approx(result[0]["duration_sec"])

    def test_short_heavy_burst_is_rated_over_the_minimum_window(self):
        # 600 lookups in one second: rated as 120 qps over the 5 s window, not 600
        records = [
            DNSRecord(ts=1700000000.0 + i / 600, src="10.0.0.5", dst="10.0.0.1", query=f"h{i}.example.com", qtype="A")
            for i in range(600)
        ]
        result = analyze_query_velocity(records)
        assert result[0]["qps"] == pytest.approx(120, rel=0.01)
        assert result[0]["window_sec"] == 5.0
        assert result[0]["duration_sec"] == pytest.approx(1.0, abs=0.1)

    def test_untimed_queries_do_not_distort_velocity_span(self):
        records = [
            DNSRecord(ts=1700000000.0 + i / 600, src="10.0.0.5", dst="10.0.0.1", query=f"h{i}.example.com", qtype="A")
            for i in range(600)
        ]
        records.extend(
            DNSRecord(ts=0.0, src="10.0.0.5", dst="10.0.0.1", query=f"u{i}.example.com", qtype="A", timed=False)
            for i in range(5)
        )
        result = analyze_query_velocity(records)
        assert len(result) == 1
        assert result[0]["queries"] == 600
        assert result[0]["qps"] == pytest.approx(120, rel=0.01)
        assert result[0]["duration_sec"] == pytest.approx(1.0, abs=0.1)
