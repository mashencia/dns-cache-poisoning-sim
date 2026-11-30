# Visualizer

Drop this `viz/` folder into the repo root (next to `run.py` and `dns_demo/`), on the
AllenIntegration branch. No extra packages needed (Python standard library only).

    python -m viz.server        # then open http://localhost:8000

- `trace.py`  runs the real simulation and records every event (it mirrors
  `harness/runner.py`; it does not modify any teammate's module)
- `server.py` serves the page and `/api/run`
- `index.html` the replay UI (play/pause, step, scrub, speed)
