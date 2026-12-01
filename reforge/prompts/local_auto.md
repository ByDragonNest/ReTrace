WORKFLOW (static first)
1. review_leads if offered; ghidra__list_imports, then attack_surface with the import names.
2. For a dangerous sink: ghidra__get_xrefs_to the import, decompile each caller, trace each argument back to its origin.
3. Input reaches the sink unchecked: record_dataflow, then add_finding (CWE, call-site address, evidence_refs). Path incomplete: HYPOTHESIS naming the missing step.
4. Confirm at runtime only what you traced: search_tools "x64dbg breakpoint" loads the debugger.
With reach tools: call reach__build_cfg once, early, before any other reach tool.
