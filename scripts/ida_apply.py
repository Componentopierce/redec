"""Apply a redec export to an IDA database headlessly (idalib, no IDA window).

    python scripts/ida_apply.py <binary-or-.i64> <redec_ida.py> [--no-analysis]

Opens the database with idalib, runs the script produced by `redec export-ida`
or `redec export-ida-preload`, and saves the .i64 next to the input. The result
can then be opened by an IDA MCP server (idalib_open) or IDA itself.

Needs IDA 9.x with idalib and its `idapro` Python package installed
(`pip install <IDA>/idalib/python` then `py-activate-idalib.py`).
"""
import os
import sys
import time

import idapro  # must be imported before any ida_* module


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 2:
        print(__doc__)
        return 2
    target, script = (os.path.abspath(a) for a in args)
    analyze = "--no-analysis" not in sys.argv

    t0 = time.perf_counter()
    if idapro.open_database(target, analyze) != 0:
        print("idalib: could not open %s" % target)
        return 1
    import ida_auto
    ida_auto.auto_wait()
    t1 = time.perf_counter()

    with open(script, encoding="utf-8") as f:
        code = compile(f.read(), script, "exec")
    exec(code, {"__name__": "__main__", "__file__": script})
    ida_auto.auto_wait()
    t2 = time.perf_counter()

    idapro.close_database(True)
    print("ida_apply: open+analysis %.1fs, redec script %.1fs" % (t1 - t0, t2 - t1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
