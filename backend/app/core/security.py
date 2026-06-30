import jwt
import bcrypt
import hashlib
import hmac
from datetime import datetime, timedelta
from backend.app.core.config import SECRET_KEY, ALGORITHM, ACCESS_TOKEN_EXPIRE_MINUTES

def hash_api_key(api_key: str) -> str:
    """Return a deterministic SHA-256 hash for API key storage and lookup."""
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()

def verify_api_key(plain_api_key: str, stored_key: str) -> bool:
    """Verify API keys, with legacy plaintext compatibility during migration."""
    hashed = hash_api_key(plain_api_key)
    return hmac.compare_digest(hashed, stored_key) or hmac.compare_digest(plain_api_key, stored_key)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode('utf-8'), hashed_password.encode('utf-8'))

def get_password_hash(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')

def create_access_token(data: dict, expires_delta: timedelta = None) -> str:
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt
