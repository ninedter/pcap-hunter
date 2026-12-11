"""The legacy Streamlit Dashboard's attack timeline chart."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import streamlit as st

from app.analysis.narrator import AttackNarrator
from app.ui.charts import plot_attack_timeline
from app.ui.layout import render_chart_hint

TIMELINE_UNAVAILABLE = "Attack timeline unavailable: this saved analysis has no timeline."


def dashboard_timeline_events(session_state: Mapping[str, Any], beacon_records: list[dict]) -> list[dict] | None:
    """Events the Dashboard's attack timeline shows, or None when a restored analysis has no timeline.

    A restored session (``restored_analysis_ids``) shows the timeline it loaded as saved,
    with its events' finding severities. An empty saved timeline stays empty. A missing
    one (never saved, or its build failed with ``attack_timeline_unavailable``) is
    unavailable: it is not rebuilt from beacon rows that carry no findings.

    A live run shows the timeline it built. Only a live run without one builds events
    from its rows, which have no findings, so a beacon there keeps its score-derived
    severity.
    """
    timeline = session_state.get("attack_timeline")
    if session_state.get("restored_analysis_ids"):
        return None if timeline is None else [event for event in timeline if isinstance(event, dict)]
    if timeline:
        return [event for event in timeline if isinstance(event, dict)]
    return [
        event.to_dict()
        for event in AttackNarrator().create_timeline(
            dns_analysis=session_state.get("dns_analysis"),
            yara_results=session_state.get("yara_results"),
            beacon_results=beacon_records,
            tls_analysis=session_state.get("tls_analysis"),
        )
    ]


def render_dashboard_attack_timeline(beacon_records: list[dict]) -> None:
    """Draw the full-width attack timeline from the session's events, or say a restored one is unavailable."""
    events = dashboard_timeline_events(st.session_state, beacon_records)
    if events is None:
        st.caption(TIMELINE_UNAVAILABLE)
    elif events:
        st.plotly_chart(plot_attack_timeline(events), width="stretch")
        render_chart_hint("Diamond markers show events by severity and time.")
