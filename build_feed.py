"""Build and sign the Even Keel data feed (data only, never code: App Review guideline 2.5.2).

    python3 tools/feed/build_feed.py --key KEY.pem --out DIR [--last DIR/feed.json] [--gdmf FILE --sofa FILE]

Writes DIR/feed.json and DIR/feed.json.sig (base64 Ed25519 signature over the exact bytes of feed.json).
Sources:
  - Apple's public software list (gdmf.apple.com/v2/pmv): latest macOS per major version, with posting dates.
  - SOFA (sofafeed.macadmins.io): latest XProtect version and date; also a cross-check on macOS.
  - SOFA's Safari feed: latest Safari per version line.
  - Google's Chrome version history API: newest Chrome for Mac that has fully rolled out (not a staged rollout).
Safari and Chrome are optional fields: apps that don't know them ignore them, so the schema stays 1.
Refuses to write anything if a source is missing, the two disagree, or a value is out of bounds. The old feed then
stays published and the app sees it expire, which is safer than publishing a wrong "you're up to date".
Stdlib only; signing uses `openssl pkeyutl` (OpenSSL 3).
"""
import argparse
import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
import http.client
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

GDMF = 'https://gdmf.apple.com/v2/pmv'
SOFA = 'https://sofafeed.macadmins.io/v1/macos_data_feed.json'
SAFARI = 'https://sofafeed.macadmins.io/v2/safari_data_feed.json'
CHROME = ('https://versionhistory.googleapis.com/v1/chrome/platforms/mac/channels/stable/versions/all/releases'
          '?filter=endtime=none&order_by=version%20desc')
VALID_DAYS = 7
OPENSSL = os.environ.get('OPENSSL', 'openssl')   # must be OpenSSL 3+ (macOS's LibreSSL has no Ed25519)
VERSION = re.compile(r'^\d{1,3}(\.\d{1,3}){0,2}$')
XPROTECT = re.compile(r'^\d{1,7}$')
CHROME_VERSION = re.compile(r'^\d{1,4}(\.\d{1,5}){3}$')


# gdmf.apple.com chains to Apple Root CA, which Linux CA stores don't include. Trust exactly that root for Apple's
# server (taken from macOS's built-in root store; SHA-256 B0:B1:73:0E:...:10:01:F0:24, as Apple publishes it).
# Every other source uses the normal system trust store.
APPLE_ROOT = Path(__file__).with_name('apple-root-ca.pem')


def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent': 'feed-builder'})
    ctx = ssl.create_default_context(cafile=str(APPLE_ROOT)) if url.startswith('https://gdmf.apple.com/') else None
    with urllib.request.urlopen(req, timeout=30, context=ctx) as r:
        if r.status != 200:
            raise SystemExit(f'{url}: HTTP {r.status}')
        return json.loads(r.read(5_000_000))


def fetch_optional(url):
    # A browser source being down leaves that browser out; it never blocks the macOS data.
    try:
        return fetch(url)
    except (SystemExit, OSError, ValueError, http.client.HTTPException) as e:
        print(f'warning: {url} unreachable: {repr(e)[:200]}', file=sys.stderr)
        return None


def epoch(s):
    """'2026-11-09' or '2026-11-20T18:01:49Z' → seconds since 1970 (UTC)."""
    s = s.replace('Z', '+00:00')
    d = datetime.fromisoformat(s) if 'T' in s else datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
    return int(d.timestamp())


def vkey(v):
    return tuple(int(x) for x in v.split('.')) + (0,) * (3 - v.count('.') - 1)


def latest_per_major(gdmf):
    best = {}
    for e in gdmf['PublicAssetSets']['macOS']:
        v = e['ProductVersion']
        if not VERSION.fullmatch(v):
            raise SystemExit(f'odd macOS version from Apple: {v!r}')
        major = int(v.split('.')[0])
        if major not in best or vkey(v) > vkey(best[major]['version']):
            best[major] = dict(major=major, version=v, build=e.get('Build', ''), released=epoch(e['PostingDate']))
    return [best[m] for m in sorted(best, reverse=True)]


def safari_lines(feed):
    out = []
    for e in feed.get('AppVersions', []):
        v = e['Latest']['ProductVersion']
        if not VERSION.fullmatch(v):
            raise SystemExit(f'odd Safari version: {v!r}')
        out.append(dict(major=int(v.split('.')[0]), version=v, released=epoch(e['Latest']['ReleaseDate'])))
    if not 1 <= len(out) <= 5 or len({s['major'] for s in out}) != len(out):
        raise SystemExit(f'expected 1-5 distinct Safari lines, got {[s["version"] for s in out]}')
    return sorted(out, key=lambda s: -s['major'])


def chrome_latest(feed):
    full = [r for r in feed.get('releases', []) if r.get('fraction') == 1]
    if not full:
        raise SystemExit('no fully rolled-out Chrome release')
    for r in full:
        if not CHROME_VERSION.fullmatch(r['version']):
            raise SystemExit(f'odd Chrome version: {r["version"]!r}')
    best = max(full, key=lambda r: tuple(int(x) for x in r['version'].split('.')))
    return dict(version=best['version'], released=epoch(re.sub(r'\.\d+', '', best['serving']['startTime'])))


def build(gdmf, sofa, now, last_version, safari, chrome, last=None):
    # Any malformed source (missing key, wrong type, bad date) is a clean refusal, never a half-built feed.
    try:
        return _build(gdmf, sofa, now, last_version, safari, chrome, last or {})
    except (KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
        raise SystemExit(f'malformed source data: {type(e).__name__}: {e}')


def _build(gdmf, sofa, now, last_version, safari, chrome, last):
    macos = latest_per_major(gdmf)
    if not 1 <= len(macos) <= 10:
        raise SystemExit(f'expected 1-10 macOS lines, got {len(macos)}')
    # Cross-check the newest line with SOFA. A disagreement means one source is wrong or mid-update: publish nothing.
    sofa_latest = sofa['OSVersions'][0]['Latest']['ProductVersion']
    if vkey(sofa_latest) != vkey(macos[0]['version']):
        raise SystemExit(f'sources disagree on latest macOS: Apple {macos[0]["version"]}, SOFA {sofa_latest}')
    xp = sofa['XProtectPlistConfigData']
    xp_version = str(xp['com.apple.XProtect'])
    if not XPROTECT.fullmatch(xp_version):
        raise SystemExit(f'odd XProtect version: {xp_version!r}')
    in_bounds(*[m['released'] for m in macos], epoch(xp['ReleaseDate']), now=now)
    version = int(time.strftime('%Y%m%d%H%M', time.gmtime(now)))
    if version <= last_version:
        raise SystemExit(f'feed version must only go up: {version} <= {last_version}')
    feed = dict(schema=1, version=version, generated=now, expires=now + VALID_DAYS * 86400,
                macos=macos, xprotect=dict(version=xp_version, released=epoch(xp['ReleaseDate'])), sources=[GDMF, SOFA])
    # Browsers are optional: a bad or missing source leaves only that browser out (the app reads it as not checked),
    # so one flaky source never stops macOS and XProtect data from updating.
    for name, url, data, parse, dates in [('safari', SAFARI, safari, safari_lines, lambda v: [s['released'] for s in v]),
                                          ('chrome', CHROME, chrome, chrome_latest, lambda v: [v['released']])]:
        try:
            if data is None:
                raise SystemExit('source unreachable')
            value = parse(data)
            if name == 'safari' and value[0]['major'] < macos[0]['major']:
                # Safari's major tracks macOS. An older newest line means the source is stale: an old Safari would read Good.
                raise SystemExit(f"newest Safari {value[0]['version']} is older than macOS {macos[0]['major']}")
            # Never publish an older "latest" than last time: a rolled-back source would make old browsers read current.
            newest, before = (value[0], (last.get('safari') or [{}])[0]) if name == 'safari' else (value, last.get('chrome') or {})
            if 'version' in before and vkey(newest['version']) < vkey(before['version']):
                raise SystemExit(f"{name} went backwards: {newest['version']} < {before['version']}")
            in_bounds(*dates(value), now=now)
        except (SystemExit, KeyError, TypeError, ValueError, AttributeError, IndexError) as e:
            print(f'warning: leaving {name} out of the feed: {repr(e)[:200]}', file=sys.stderr)
            continue
        feed[name] = value
        feed['sources'].append(url)
    return feed


def in_bounds(*whens, now):
    for when in whens:
        if not epoch('2020-01-01') <= when <= now + 86400:
            raise SystemExit(f'date out of bounds: {when}')


def sign(path, key):
    # Ed25519 signs in one shot, so OpenSSL needs a real file (it can't read the message from a pipe).
    out = subprocess.run([OPENSSL, 'pkeyutl', '-sign', '-rawin', '-inkey', str(key), '-in', str(path)],
                         capture_output=True, check=True).stdout
    if len(out) != 64:
        raise SystemExit('signing failed: Ed25519 signatures are 64 bytes')
    return base64.b64encode(out)


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--key', required=True, type=Path)
    p.add_argument('--out', required=True, type=Path)
    p.add_argument('--last', type=Path, help='the currently published feed.json, to enforce version only goes up')
    p.add_argument('--gdmf', type=Path, help='use a saved Apple response instead of fetching (tests)')
    p.add_argument('--sofa', type=Path, help='use a saved SOFA response instead of fetching (tests)')
    p.add_argument('--safari', type=Path, help='use a saved SOFA Safari response instead of fetching (tests)')
    p.add_argument('--chrome', type=Path, help='use a saved Chrome version history response instead of fetching (tests)')
    p.add_argument('--now', type=int, help='fixed clock (tests)')
    a = p.parse_args()
    gdmf = json.loads(a.gdmf.read_text()) if a.gdmf else fetch(GDMF)
    sofa = json.loads(a.sofa.read_text()) if a.sofa else fetch(SOFA)
    safari = json.loads(a.safari.read_text()) if a.safari else fetch_optional(SAFARI)
    chrome = json.loads(a.chrome.read_text()) if a.chrome else fetch_optional(CHROME)
    last_feed, last = {}, 0
    if a.last and a.last.exists():
        # The published feed must be readable: anything odd stops the build rather than skipping the checks against it.
        last_feed = json.loads(a.last.read_text())
        if not isinstance(last_feed, dict) or type(last_feed.get('version')) is not int:
            raise SystemExit('last published feed has no version')
        last = last_feed['version']
    feed = build(gdmf, sofa, a.now or int(time.time()), last, safari, chrome, last=last_feed)
    data = (json.dumps(feed, sort_keys=True, separators=(',', ':')) + '\n').encode()
    if len(data) > 64_000:
        raise SystemExit('feed too large')
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / 'feed.json').write_bytes(data)
    (a.out / 'feed.json.sig').write_bytes(sign(a.out / 'feed.json', a.key) + b'\n')
    print(f"feed {feed['version']}: macOS {', '.join(m['version'] for m in feed['macos'])} · XProtect {feed['xprotect']['version']}"
          f" · Safari {', '.join(s['version'] for s in feed.get('safari', [])) or 'left out'}"
          f" · Chrome {feed.get('chrome', {}).get('version', 'left out')}")


if __name__ == '__main__':
    sys.exit(main())
