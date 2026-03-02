import os

SCRIPT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
PASSWORDS = os.path.join(SCRIPT_DIR, 'passwords.txt')
CONNECT_TIMEOUT = 1.5

def get_password_variants(password):
    """Generate case variations of a password, deduplicated."""
    variants = [
        password,
        password.upper(),
        password.capitalize(),
        "".join(c.lower() if i % 2 == 0 else c for i, c in enumerate(password)),
        "".join(c.upper() if i % 2 == 0 else c for i, c in enumerate(password)),
    ]
    seen = set()
    unique = []
    for v in variants:
        if v not in seen:
            seen.add(v)
            unique.append(v)
    return unique