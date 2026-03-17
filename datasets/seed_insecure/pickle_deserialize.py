# Vulnerable: Insecure pickle deserialization
import pickle
import base64

def load_user_data(data_bytes):
    """Load user data from pickled bytes - VULNERABLE to arbitrary code execution."""
    return pickle.loads(data_bytes)

def load_from_file(filepath):
    """Load object from pickle file - VULNERABLE to deserialization attack."""
    with open(filepath, "rb") as f:
        return pickle.load(f)

def load_base64_pickle(b64_string):
    """Load base64-encoded pickle - VULNERABLE."""
    raw = base64.b64decode(b64_string)
    return pickle.loads(raw)

if __name__ == "__main__":
    data = pickle.dumps({"user": "test"})
    print(load_user_data(data))
