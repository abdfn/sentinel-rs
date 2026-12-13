"""从 HAR 里抽取浏览器指纹与 OpenAI 侧版本标记，用于对齐 sentinel-rs 的常量。

用法: python tools/har_fingerprint.py <chatgpt.har>
"""
import collections
import json
import re
import sys

path = sys.argv[1] if len(sys.argv) > 1 else r'C:\Users\12397\Desktop\chatgpt.com.har'
log = json.load(open(path, encoding='utf-8'))['log']
entries = log['entries']

ua = collections.Counter()
cha = collections.Counter()
chm = collections.Counter()
chp = collections.Counter()
al = collections.Counter()
oai_hdrs = collections.Counter()
client_versions = collections.Counter()
accept = collections.Counter()

for e in entries:
    req = e['request']
    hdrs = {}
    for h in req['headers']:
        hdrs.setdefault(h['name'].lower(), h['value'])
    if 'user-agent' in hdrs:
        ua[hdrs['user-agent']] += 1
    for key, bucket in (('sec-ch-ua', cha), ('sec-ch-ua-mobile', chm),
                        ('sec-ch-ua-platform', chp), ('accept-language', al),
                        ('accept', accept)):
        if key in hdrs:
            bucket[hdrs[key]] += 1
    for name in hdrs:
        if name.startswith('x-oai') or 'version' in name or name.startswith('oai-'):
            oai_hdrs[name] += 1
    # URL / body 里的版本号
    blob = req['url'] + ' ' + (req.get('postData', {}) or {}).get('text', '')
    for m in re.finditer(r'(?:client[_\-]?version[\"=: ]+|v=)(\d{8,})', blob):
        client_versions[m.group(1)] += 1
    for m in re.finditer(r'\"?version\"?:\s*\"?(\d{2,}[\.\d]*)\"?', blob[:4000]):
        client_versions['body:' + m.group(1)] += 1


def dump(title, counter, limit=8):
    print('== %s ==' % title)
    for value, count in counter.most_common(limit):
        print('  %5dx  %s' % (count, value))
    print()


dump('USER-AGENT', ua, 4)
dump('SEC-CH-UA', cha, 4)
dump('SEC-CH-UA-MOBILE', chm, 4)
dump('SEC-CH-UA-PLATFORM', chp, 4)
dump('ACCEPT-LANGUAGE', al, 4)
dump('ACCEPT', accept, 3)
dump('OAI/VERSION HEADERS', oai_hdrs, 20)
dump('CLIENT VERSION CANDIDATES', client_versions, 20)
