"""Pure-Python core of Xref Inspector (standard library only, no Binary Ninja imports).

Modules:

``models``      access kinds, ``XrefResult`` and the text rules shared by everything
``classifier``  IL operation/role -> access kind rules (including intrinsics)
``iltree``      bounded IL trees; references (constants and data-flow values), field accesses, constants
``layout``      type layouts, the field name at an offset and the member reached by a path
``enum_xref``   enumeration member uses, flag decomposition, display-type overrides
``enum_filter`` filtering enumeration member uses by function, form, data and label
``filters``     filtering, sorting, summaries and the function and offset list parsers
``export``      JSON and CSV export (format version 2) with strict readers (versions 1 and 2)
``enum_export`` JSON and CSV export of enumeration member uses with strict readers
``ledger``      the record of highlights applied by the plugin
``report``      Markdown and plain-text reports
``strictjson``  bounded JSON decoding used by the readers
"""
