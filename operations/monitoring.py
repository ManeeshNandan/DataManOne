"""Aggregate-only metrics formatting and a verified HTTPS readiness probe."""
import argparse
import json
import ssl
import sys
import time
from urllib.parse import urlsplit
from urllib.request import build_opener, HTTPSHandler, HTTPRedirectHandler, ProxyHandler, Request

METRICS = ('dmo_collectors_active', 'dmo_collectors_recent', 'dmo_collectors_stale',
           'dmo_delivery_pending', 'dmo_delivery_due', 'dmo_delivery_retrying', 'dmo_alerts_open',
           'dmo_reports_queued', 'dmo_reports_running', 'dmo_reports_stalled',
           'dmo_reports_failed', 'dmo_notifications_pending', 'dmo_notifications_retrying')


def render_metrics(values):
    if set(values) != set(METRICS) or any(type(value) is not int or value < 0 for value in values.values()):
        raise ValueError('Invalid aggregate metric contract')
    return ''.join(f'# TYPE {key} gauge\n{key} {values[key]}\n' for key in METRICS)


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def readiness_url(url):
    try:
        p = urlsplit(url)
        if p.scheme != 'https' or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment or p.path != '/health/ready/' or any(ord(c) <= 32 or ord(c) >= 127 for c in url):
            raise ValueError('Expected HTTPS readiness URL with no credentials, query or fragment')
        if p.port is not None and not 1 <= p.port <= 65535: raise ValueError('Invalid port')
    except (ValueError, TypeError) as exc:
        raise ValueError('Invalid readiness URL') from exc
    return url


def probe(url, ca=None, timeout=5, opener=None):
    url = readiness_url(url)
    if type(timeout) is not int or not 1 <= timeout <= 30: raise ValueError('Timeout must be 1–30 seconds')
    start = time.monotonic()
    try:
        if opener is None:
            context = ssl.create_default_context(cafile=ca)
            opener = build_opener(ProxyHandler({}), HTTPSHandler(context=context), NoRedirect())
        with opener.open(Request(url, headers={'Accept': 'application/json'}, method='GET'), timeout=timeout) as response:
            status = response.status
            if status != 200: raise ValueError('Readiness check unsuccessful')
            raw = response.read(4097)
            if len(raw) > 4096: raise ValueError('Readiness response too large')
            result = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique)
            if not isinstance(result, dict) or result.keys() != {'ready'} or result['ready'] is not True:
                raise ValueError('Invalid readiness response')
        ready = True
    except Exception:
        # Never include URL, certificate content, response body or raw exception details in evidence.
        ready = False
    return {'ready': ready, 'elapsed_ms': round((time.monotonic() - start) * 1000, 2)}


def _unique(pairs):
    result = {}
    for k, v in pairs:
        if k in result: raise ValueError('Duplicate readiness field')
        result[k] = v
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True); parser.add_argument('--ca'); parser.add_argument('--timeout', type=int, default=5)
    args = parser.parse_args()
    result = probe(args.url, args.ca, args.timeout)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['ready'] else 1

if __name__ == '__main__': sys.exit(main())
