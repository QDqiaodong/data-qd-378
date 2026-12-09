# Live frame transfer budget

A local laboratory service serves deterministic calibration frames and charges each in-flight frame against one byte budget. After atomically replacing the JSON profile, an operator can reload it on a live TCP connection. A smaller limit prevents new admissions even if already admitted bytes exceed it. The old transfer completes under its original revision and releases its reservation. Invalid or stale profiles preserve the active budget.

Run `python3 -B frame_gate.py PROFILE.json` with a file such as `{"revision":1,"budget":16}`. The gateway prints its loopback port. Send newline-delimited JSON `{"status":true}`, `{"reload":true}` or `{"frame":12}`. On successful frame requests, the response has a JSON header followed by exactly the advertised raw bytes. A rejected request has a JSON error without a frame body. The listener is intended for a trusted local environment and accepts up to 16 simultaneous sessions.

Python 3.11 standard library. Run `python3 -B -m unittest -v` and `python3 -B demo.py`. The synthetic demo reduces the limit from 16 to 6 with 12 bytes in flight, refuses a new request, and then confirms the original session reads the old and new frame revisions in sequence.
