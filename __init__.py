"""Binary Ninja entry point for Xref Inspector.

Binary Ninja imports this folder as a package under a name it chooses, so every
import below is relative.
"""

try:
    from .xref_inspector.plugin import register as _r

    _r()
except ImportError:
    pass
