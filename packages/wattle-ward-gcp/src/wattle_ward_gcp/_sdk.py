"""Lazy Google Cloud SDK loader so base installs remain lightweight and contract-testable."""

from __future__ import annotations

import importlib
from typing import Any

from wattle_ward_core.domain.errors import AdapterNotConfiguredError


def require_gcp_module(module_path: str, *, adapter_name: str, extra_hint: str = "sdk") -> Any:
    """Lazily import a `google.cloud.*` module or raise `AdapterNotConfiguredError`."""
    try:
        return importlib.import_module(module_path)
    except ImportError as exc:
        raise AdapterNotConfiguredError(
            f"{adapter_name} requires '{module_path}' "
            f"(install with `pip install wattle-ward-gcp[{extra_hint}]`)."
        ) from exc


def is_gcp_error_name(exc: BaseException, *names: str) -> bool:
    """Check whether an exception matches a google.api_core exception class name."""
    cls_names = {cls.__name__ for cls in type(exc).__mro__}
    return any(n in cls_names for n in names)
