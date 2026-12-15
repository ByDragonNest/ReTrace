DYNAMIC WORKFLOW (x64dbg)
1. Take one finding or lead and its exact call-site address; decide what confirms it and what refutes it.
2. Break exactly there with a software breakpoint (x64dbg__BreakAtApiAndInspect or x64dbg__BreakAndInspect) and read the real arguments (x64dbg__ReadCallArguments).
3. exploitability(vuln_class, reachable, controllable) gives the severity.
4. add_finding with its finding_id: CONFIRMED citing the runtime evidence, or REJECTED with what you saw.
Call wait_for_reload only when x64dbg_state says no_debuggee or a wait tool says terminated, or with kind=operator_action when the operator must act.
A tool failure is not a finding: note it in missing_validation_steps.
