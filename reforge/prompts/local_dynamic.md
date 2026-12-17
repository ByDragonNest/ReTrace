DYNAMIC WORKFLOW (x64dbg)
1. Pick one lead and call site: know what confirms or refutes it.
2. Break there (x64dbg__BreakAtApiAndInspect or x64dbg__BreakAndInspect), read the arguments.
3. exploitability(vuln_class, reachable, controllable); add_finding by finding_id: CONFIRMED with runtime evidence, or REJECTED with what you saw.
Ends early: smallest input (command, registry, environment): SetDebuggeeCommandLine, stage_input_file, Frida spawn, operator; one input per run, never repeat a tried input.
Call wait_for_reload only when x64dbg_state says no_debuggee or a wait tool says terminated, or with kind=operator_action for an operator step.
A tool failure is not a finding: note it in missing_validation_steps.
