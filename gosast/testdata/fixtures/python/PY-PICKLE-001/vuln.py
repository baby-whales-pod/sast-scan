import pickle

# VULN: deserialising untrusted data with pickle.loads()
def load_user_session(data):
    return pickle.loads(data)

def load_from_file(path):
    with open(path, 'rb') as f:
        return pickle.load(f)
