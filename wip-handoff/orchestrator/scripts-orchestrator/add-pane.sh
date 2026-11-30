#!/bin/sh
# usage: add-pane.sh <tab id> <new terminal> <anchor terminal> <right|down>; retries; restores the person's focus.
ST=$(herdr-app status); OTAB=$(echo "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['tab'])"); OPANE=$(echo "$ST" | python3 -c "import json,sys; print(json.load(sys.stdin)['focused_pane'])")
R=""
for i in 1 2 3 4 5 6 7 8; do
  herdr-app do tab.select "{\"id\":\"$1\"}" >/dev/null 2>&1; herdr-app do pane.focus "{\"terminal\":\"$3\"}" >/dev/null 2>&1
  R=$(herdr-app do terminal.keep "{\"terminal\":\"$2\",\"place\":\"$4\"}" 2>/dev/null | python3 -c "import json,sys
try: print(json.load(sys.stdin).get('tab',''))
except Exception: print('')")
  [ -n "$R" ] && break; sleep 2
done
echo "${R:-FAILED}"
herdr-app do tab.select "{\"id\":\"$OTAB\"}" >/dev/null; herdr-app do pane.focus "{\"pane\":\"$OPANE\"}" >/dev/null
