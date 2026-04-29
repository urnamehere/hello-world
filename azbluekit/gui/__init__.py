"""Editable web UI ('lab') for azbluekit.

Loads the bundled fixtures into mutable in-memory state, lets the user edit
them in the browser, and re-runs checks against the edited tenant so the
effect of a configuration change is visible immediately.
"""

from azbluekit.gui.state import LabState, FIXTURE_FILES

__all__ = ["LabState", "FIXTURE_FILES", "create_app"]


def create_app(state: "LabState | None" = None):
    from azbluekit.gui.app import create_app as _create_app

    return _create_app(state)
