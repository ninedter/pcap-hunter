#!/bin/sh
# usage: ORCH_TAB=<your orchestrator tab id> grid.sh "<tab name>" A [B C D]   (agents started pane-less via hc run --bg)
# Builds a 2x2 grid: B right of A, C below A, D below B. Restores the person's focus afterwards.
NAME="$1"; shift; A=$1; B=$2; C=$3; D=$4
ST=$(herdr-app status); OTAB=$(echo "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['tab'])"); OPANE=$(echo "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['focused_pane'])")
[ -n "$ORCH_TAB" ] && herdr-app do tab.select "{\"id\":\"$ORCH_TAB\"}" >/dev/null 2>&1   # new tabs open in the SHOWN space
TAB=""; for i in 1 2 3 4 5 6 7 8; do TAB=$(herdr-app do terminal.keep "{\"terminal\":\"$A\",\"place\":\"tab\"}" 2>/dev/null | python3 -c "import json,sys
try: print(json.load(sys.stdin).get('tab',''))
except Exception: print('')"); [ -n "$TAB" ] && break; sleep 2; done
[ -z "$TAB" ] && { echo "FAILED to keep $A"; exit 1; }
herdr-app do tab.rename "{\"id\":\"$TAB\",\"name\":\"$NAME\"}" >/dev/null
place() { for i in 1 2 3 4 5 6; do herdr-app do tab.select "{\"id\":\"$TAB\"}" >/dev/null 2>&1; herdr-app do pane.focus "{\"terminal\":\"$2\"}" >/dev/null 2>&1
  R=$(herdr-app do terminal.keep "{\"terminal\":\"$1\",\"place\":\"$3\"}" 2>/dev/null | python3 -c "import json,sys
try: print(json.load(sys.stdin).get('tab',''))
except Exception: print('')"); [ -n "$R" ] && return 0; sleep 2; done; echo "FAILED to place $1"; }
[ -n "$B" ] && place "$B" "$A" right
[ -n "$C" ] && place "$C" "$A" down
[ -n "$D" ] && place "$D" "$B" down
herdr-app do tab.select "{\"id\":\"$OTAB\"}" >/dev/null; herdr-app do pane.focus "{\"pane\":\"$OPANE\"}" >/dev/null
echo "$TAB"
