"""pytest compatibility shim
===========================

Pytest changed the signature of :class:`_pytest.monkeypatch.MonkeyPatch.setitem`
starting with **pytest 7.4** (the *raising* keyword‑only parameter was added).
Older versions – still used by parts of the test‑suite – expect the legacy
behaviour *without* that parameter.

This tiny shim patches the method **at import time** so the same codebase runs
cleanly with both the old and the new API.

Usage: the module is *import side‑effect* only.  Add a single import at the end
of ``src/__init__.py`` so it is executed once during package initialisation:

```python
# src/__init__.py (bottom)
import src.pytest_compat  # noqa: E402  (keep at the very end)
```
"""
from __future__ import annotations

from _pytest.monkeypatch import MonkeyPatch

# ---------------------------------------------------------------------------
# Detect the presence of the *raising* keyword‑only parameter.  We cannot rely
# on ``inspect.signature`` here because older versions of CPython include
# ``raising`` in ``__code__.co_varnames`` even for **kwargs; therefore we probe
# the code object directly which is stable across Python versions.
# ---------------------------------------------------------------------------
if "raising" not in MonkeyPatch.setitem.__code__.co_varnames:  # pragma: no cover

    def _setitem(self, mapping, name, value, *, raising=True):  # type: ignore[override]
        """Back‑ported implementation compatible with pytest < 7.4."""
        if raising and name not in mapping:
            raise KeyError(name)
        mapping[name] = value

    # Monkey‑patch in place – mypy: we intentionally reassign
    MonkeyPatch.setitem = _setitem  # type: ignore[assignment]
