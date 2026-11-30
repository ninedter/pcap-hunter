### Phase 4 — package "evidence-cited LLM output" (STRAT-9; 2026-10 research "evidence-cited AI assistance")

1. Replace free-form LLM report synthesis with schema-validated JSON: the model must return claims
   `{statement, severity, confidence, evidence_ids: [...], techniques: [...]}` + a narrative summary; evidence IDs refer
   to records you pass in the prompt (finding IDs / evidence record IDs from the persisted evidence snapshot). Validate
   with Pydantic; resolve every cited ID server-side against the analysis' evidence; drop or flag claims citing unknown
   IDs; produce an explicit "insufficient evidence" outcome when nothing resolves. Retry once on invalid JSON, then fall
   back to the existing deterministic summary (deterministic findings must stay usable without a model).
2. Works for every provider path (LM Studio/OpenAI-compatible JSON mode or tool/function calling where supported,
   Anthropic tool use, subscription CLIs with a JSON-only instruction), respects the Phase 1 egress policy and deadlines,
   and keeps the Phase 1 prompt sanitisation of untrusted capture strings.
3. Persist claims + resolution results with the analysis; render them in React (claims with clickable citations that
   open the cited evidence) and in the PDF (claims table with evidence IDs; still escaped per SEC-5).
4. Tests: fake providers returning valid/invalid/hallucinated-ID outputs, production-shape evidence, PDF section
   (extend `tests/test_pdf_integration.py::test_html_contains_every_expected_section`), React tests.
**You own:** `app/llm/**` (report synthesis path), `app/contracts/llm.py` (new), claim persistence wiring in
`app/services/analysis.py` (coordinate: keep it a small additive call), PDF claims section, React report/claims UI,
tests. **Do not edit:** detector code, registry/lineage code.
