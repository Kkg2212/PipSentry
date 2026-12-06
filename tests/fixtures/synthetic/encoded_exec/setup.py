# Test data only. This file is analysed as text and is never executed or installed.
# Any URL uses the reserved .invalid domain, which can never resolve.
import base64

# Decodes to: print('harmless fixture')
exec(base64.b64decode("cHJpbnQoJ2hhcm1sZXNzIGZpeHR1cmUnKQ=="))
