import json

# Safe: use JSON instead of pickle for untrusted data
def load_user_session(data):
    return json.loads(data)
