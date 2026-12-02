DYNAMIC WORKFLOW (x64dbg)
1. Take one finding or lead and its exact call-site address; decide what observation confirms it and what refutes it.
2. Break exactly there with a software breakpoint (x64dbg__BreakAtApiAndInspect or x64dbg__BreakAndInspect) and read the real arguments (x64dbg__ReadCallArguments).
3. exploitability(vuln_class, reachable, controllable) gives the severity.
4. add_finding with the same title and location: CONFIRMED citing the runtime evidence id, or REJECTED with what you observed.
Call wait_for_reload only when x64dbg_state says terminated_confirmed (a timeout is not an exit), or with kind=operator_action when the operator must act.
