import os

# The owner's connected phone must not change what the tests start.
os.environ["KEEPASSBRO_PHONE"] = "/nonexistent/keepassbro/phone.json"
