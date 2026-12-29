"""Synthetic checks and opt-in database integration tests."""


from functools import cache


@cache
def _app_test():
    # Streamlit 1.69 allocates a scratch directory even for file-based tests.
    import atexit
    from streamlit.testing.v1 import app_test

    atexit.register(app_test.TMP_DIR.cleanup)
    return app_test.AppTest


def dashboard_test(case, timeout=30):
    """Build a Streamlit test without restoring the operator's website connections."""
    from tempfile import TemporaryDirectory
    from pathlib import Path
    from unittest.mock import patch
    from streamlit.runtime.scriptrunner import get_script_run_ctx
    import storage

    AppTest = _app_test()
    case.enterContext(patch("connections.restore"))
    case.enterContext(patch.object(storage, "remote", return_value=False))
    if storage.DATA == Path(storage.__file__).parent / "data":
        folder = case.enterContext(TemporaryDirectory())
        case.enterContext(patch.object(storage, "DATA", Path(folder)))
    # AppTest seeds session state on the bare test thread before a script exists.
    # Request a context-free lookup only during construction, never during app.run().
    with patch("streamlit.runtime.state.session_state.get_script_run_ctx",
               lambda: get_script_run_ctx(suppress_warning=True)):
        return AppTest.from_file("../app.py", default_timeout=timeout)
