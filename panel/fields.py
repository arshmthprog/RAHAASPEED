"""Encryption at rest with AES-SIV: deterministic, so lookups and unique constraints keep working."""
import base64, os
from cryptography.hazmat.primitives.ciphers.aead import AESSIV
from django.db import models
from engines import xray

def cipher():
    path = xray.HOME / "secret.key"
    if not path.exists():
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f: f.write(AESSIV.generate_key(512))
    return AESSIV(path.read_bytes())

class EncryptedTextField(models.TextField):
    def get_prep_value(self, value):
        value = super().get_prep_value(value)
        if not value: return value
        return "enc:" + base64.b64encode(cipher().encrypt(value.encode(), None)).decode()

    def from_db_value(self, value, expression, connection):
        if not value or not value.startswith("enc:"): return value
        return cipher().decrypt(base64.b64decode(value[4:]), None).decode()
