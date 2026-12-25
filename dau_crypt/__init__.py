__version__ = "0.0.0"

# The goldens load before the expressions. Loading a submodule binds its name
# on the package, and the sha256 and hmac_sha256 goldens share their names
# with two of the expressions, which must win.
from dau_crypt import hmac_sha256 as _hmac_sha256_golden, sha256 as _sha256_golden
from dau_crypt.expressions import *
