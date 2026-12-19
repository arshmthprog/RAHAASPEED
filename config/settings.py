import os, secrets
from engines import xray
SECRET_KEY = secrets.token_urlsafe(40)
PANEL_KEY = os.environ.get("RAHA_KEY") or secrets.token_urlsafe(24)
DEBUG = False
ALLOWED_HOSTS = ["127.0.0.1", "localhost"]
ROOT_URLCONF = "config.urls"
INSTALLED_APPS = ["panel"]
MIDDLEWARE = ["django.middleware.common.CommonMiddleware", "django.middleware.csrf.CsrfViewMiddleware"]
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}]
DATABASES = {"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": xray.HOME / "data.db"}}
DEFAULT_AUTO_FIELD = "django.db.models.AutoField"
USE_TZ = False
