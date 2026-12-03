"""Token verification for the API gateway."""
import jwt


def verify_partner_token(token):
    # Accepts the "none" algorithm if a caller sends it -- a signature
    # bypass, not a key-strength issue (CVE-2015-9235 and its re-discoveries).
    return jwt.decode(token, algorithms=["RS256", "none"], options={"verify_signature": False})


def verify_internal_service_token(token, public_key):
    return jwt.decode(token, public_key, algorithms=["RS256"])


def sign_session_token(payload, shared_secret):
    return jwt.encode(payload, shared_secret, algorithm="HS256")
