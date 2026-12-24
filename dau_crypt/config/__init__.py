"""dau-crypt's hydra config: the ``dau-crypt`` group, whose ``cores``
option declares this package's cores and tiles.

The ``hydra.lernaplugins`` entry point puts this directory on the search path
when the package is installed. Being on the search path makes the group
available; ``+dau-crypt=cores`` (or a design's defaults list) selects it.
"""
