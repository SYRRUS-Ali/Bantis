"""Host-configured producer identities, independent of event source labels."""
import hmac
import json
import os
import threading
import time
from pathlib import Path

from fastapi import Header, HTTPException

_lock = threading.Lock()
_windows = {}


def authenticate(authorization: str = Header(default='')):
    path = os.environ.get('DETECTION_PRODUCERS_FILE')
    if not path:
        if os.environ.get('BANTIS_ALLOW_UNAUTHENTICATED_EVENTS') == 'true':
            return {'id': 'unauthenticated-lab', 'sources': None}
        raise HTTPException(503, 'Producer credentials are unconfigured')
    try:
        config = Path(path)
        if config.is_symlink() or config.stat().st_mode & 0o077 or config.stat().st_size > 32768:
            raise ValueError()
        records = json.loads(config.read_text())
        if not isinstance(records, list) or not 1 <= len(records) <= 16:
            raise ValueError()
        identities = set()
        tokens = set()
        for record in records:
            if (not isinstance(record['id'], str) or not 1 <= len(record['id']) <= 128
                    or record['id'] in identities or not isinstance(record['token'], str)
                    or not 32 <= len(record['token']) <= 512 or not record['token'].isascii()
                    or any(char.isspace() for char in record['token']) or record['token'] in tokens
                    or not isinstance(record['sources'], list) or not record['sources']
                    or not all(isinstance(value, str) and 1 <= len(value) <= 256 for value in record['sources'])):
                raise ValueError()
            identities.add(record['id'])
            tokens.add(record['token'])
    except (OSError, ValueError, TypeError, KeyError):
        raise HTTPException(503, 'Producer credentials are invalid or unreadable') from None
    presented = authorization.removeprefix('Bearer ') if authorization.startswith('Bearer ') else ''
    identity = next((record for record in records if hmac.compare_digest(record['token'].encode(), presented.encode())), None)
    if identity is None:
        raise HTTPException(401, 'Invalid producer credential', headers={'WWW-Authenticate': 'Bearer'})
    with _lock:
        now = int(time.monotonic() // 60)
        count, window = _windows.get(identity['id'], (0, now))
        count = count if window == now else 0
        if count >= 120:
            raise HTTPException(429, 'Producer ingestion rate exceeded', headers={'Retry-After': '60'})
        if len(_windows) > 16:
            _windows.clear()
        _windows[identity['id']] = (count + 1, now)
    return identity