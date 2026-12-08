"""Allow running TRACE via ``python -m trace_engine``."""

from trace_engine.presentation.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
