# demo_project/utils.py

def add_numbers(a, b):
    """Clean function with no security issues."""
    return a + b

def load_local_config():
    with open("config.json", "r") as f:
        return f.read()
