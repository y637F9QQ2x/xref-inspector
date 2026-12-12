"""Binary Ninja entry point for Xref Inspector.

Binary Ninja imports this folder as a package under a name it chooses, so every
import below is relative. Only a missing Binary Ninja API (or an import outside
any package) is tolerated; any other import failure is a bug and is raised.
"""

try:
    from .xref_inspector.plugin import register as _r

    _r()
except ImportError as _exc:
    if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":
        raise
