"""The legacy Streamlit Dashboard's attack timeline chart."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import streamlit as st

from app.analysis.narrator import AttackNarrator
from app.ui.charts import plot_attack_timeline
from app.ui.layout import render_chart_hint


def dashboard_timeline_events(session_state: Mapping[str, Any], beacon_records: list[dict]) -> list[dict]:
    """Events the Dashboard's attack timeline shows.

    The session's ``attack_timeline`` is the saved timeline a restore loaded, whose
    events carry their detector findings' severities, or the one the live run built.
    The chart shows it. Only a session without one builds events from its live rows,
    which have no findings, so a beacon there keeps its score-derived severity.
    """
    timeline = session_state.get("attack_timeline")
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
    """Draw the full-width attack timeline from the session's events, when there are any."""
    events = dashboard_timeline_events(st.session_state, beacon_records)
    if events:
        st.plotly_chart(plot_attack_timeline(events), width="stretch")
        render_chart_hint("Diamond markers show events by severity and time.")
