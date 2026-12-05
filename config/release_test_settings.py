"""Isolated release-validation settings, never use for deployment."""
import os
from pathlib import Path
from .settings import *  # noqa: F403

if not DEBUG or os.getenv('DMO_DB_HOST') or not os.getenv('DMO_VALIDATION_DIR'):
    raise RuntimeError('Release validation requires isolated development SQLite')
DATABASES = {'default': {'ENGINE': 'django.db.backends.sqlite3', 'NAME': Path(os.environ['DMO_VALIDATION_DIR']) / 'validation.sqlite3'}}
STATIC_ROOT = Path(os.environ['DMO_VALIDATION_DIR']) / 'staticfiles'

# Prevent accidental outbound email and keep all generated files inside the lab.
EMAIL_BACKEND = 'django.core.mail.backends.locmem.EmailBackend'
MEDIA_ROOT = Path(os.environ['DMO_VALIDATION_DIR']) / 'media'
ALLOWED_HOSTS = ['localhost', '127.0.0.1', 'testserver']
