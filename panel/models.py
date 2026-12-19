from django.db import models
from .fields import EncryptedTextField

class Server(models.Model):
    link = EncryptedTextField(unique=True)
    name = models.CharField(max_length=200)
    host = models.CharField(max_length=255)
    port = models.PositiveIntegerField()
    score = models.FloatField(null=True)
    sub = EncryptedTextField(blank=True)

class Subscription(models.Model):
    url = EncryptedTextField(unique=True)
    used = models.BigIntegerField(default=0)
    total = models.BigIntegerField(default=0)
    expire = models.BigIntegerField(default=0)

class Device(models.Model):
    """A user of the LAN vless server."""
    uid = EncryptedTextField(unique=True)
    name = models.CharField(max_length=40)
    quota = models.BigIntegerField(default=0)
    used = models.BigIntegerField(default=0)
    expire = models.BigIntegerField(default=0)

class BlockedIP(models.Model):
    ip = models.GenericIPAddressField(unique=True)

class Setting(models.Model):
    key = models.CharField(max_length=40, unique=True)
    value = models.JSONField()

class Event(models.Model):
    """Connection history. Holds server names only, never links."""
    at = models.DateTimeField(auto_now_add=True)
    text = models.CharField(max_length=250)

class Source(models.Model):
    kind = models.CharField(max_length=10)
    link = models.CharField(max_length=200, unique=True)
    enabled = models.BooleanField(default=True)
    posts = models.IntegerField(default=0)
    found = models.IntegerField(default=0)
    status = models.CharField(max_length=160, blank=True)
    checked = models.DateTimeField(null=True)
