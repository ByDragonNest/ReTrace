WORKFLOW (static first)
1. review_leads if offered; ghidra__list_imports, then attack_surface with the import names; ghidra__list_strings for credentials and licence or registration messages.
2. For a dangerous sink or a string that matters: ghidra__get_xrefs_to it, decompile each caller, trace each argument back to its origin.
3. Input reaches the sink unchecked: record_dataflow, then add_finding (CWE, call-site address, evidence_refs). Path incomplete: HYPOTHESIS naming the missing step.
4. Memory-corruption or exec class: exploitability(vuln_class, reachable, controllable) gives the severity.
5. Confirm at runtime only what you traced; a HIGH or CRITICAL lead needs it if x64dbg is connected (search_tools "x64dbg breakpoint").
Reach: call reach__build_cfg once, early, before any other reach tool.
