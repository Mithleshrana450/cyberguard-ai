"""Encryption for secrets kept in the database. Each purpose has its own key derived from SECRET_KEY, so
what was stored for one purpose cannot be read as another. If SECRET_KEY changes, the values are lost."""

import base64

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import settings


def secret_box(purpose: str) -> Fernet:
    key = HKDF(algorithm=SHA256(), length=32, salt=None, info=purpose.encode()).derive(settings.SECRET_KEY.encode())
    return Fernet(base64.urlsafe_b64encode(key))
