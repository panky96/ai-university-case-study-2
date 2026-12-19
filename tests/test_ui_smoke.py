"""Headless render of the app shell and every page with Streamlit's AppTest: no exceptions allowed (uses the local demo DB)."""
import pytest
from streamlit.testing.v1 import AppTest

from data.database import ROOT

MODULES = ["overview", "alert_queue", "investigation", "fraud_intelligence", "evaluation", "control_center", "live_feed", "tool_health"]


def test_app_shell_renders():
    at = AppTest.from_file(str(ROOT / "app.py"), default_timeout=180)
    at.run()
    assert not at.exception, [e.value for e in at.exception]


@pytest.mark.parametrize("module", MODULES)
def test_page_renders(module):
    def script(name="__MODULE__"):
        import importlib
        import streamlit as st
        from ui import components as C, styles
        styles.inject()
        C.PAGES.update({k: None for k in ("alert_queue", "investigation", "fraud_intelligence", "evaluation")})
        importlib.import_module(f"ui.{name}").render()
    src = script
    at = AppTest.from_function(src, default_timeout=180)
    at.session_state["_x"] = 1
    import inspect
    at = AppTest.from_string(inspect.getsource(script).replace("__MODULE__", module).replace("def script(name=", "def script(name=") + "\nscript()\n", default_timeout=180)
    at.run()
    assert not at.exception, f"{module}: {[e.value for e in at.exception]}"
