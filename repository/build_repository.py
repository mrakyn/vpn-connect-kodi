#!/usr/bin/env python3
"""Build a static Kodi catalogue, with an explicit human release gate.
No upload, Git push, or account access. Python 3.11+ standard library only.
"""
import argparse, base64, hashlib, io, re, stat, zipfile
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree as ET
from urllib.parse import urlsplit
from html import escape

RID='repository.cloudimperium.vpnconnect'
AID='service.nordvpn.connect'
RV='1.0.0'

def sha(data):
    return hashlib.sha256(data).hexdigest()

def write_xml(el):
    ET.indent(el)
    return ET.tostring(el,encoding='utf-8',xml_declaration=True)

def build(base, out, release=None, expected=None):
    url=urlsplit(base)
    if url.scheme!='https' or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError('Use a clean HTTPS base URL')
    base=base.rstrip('/')+'/'
    out=Path(out)
    # Never overwrite previously published data; build into a fresh dir.
    if out.exists():
        raise ValueError('Output exists; choose a fresh staging directory')
    app=None
    if release is not None:
        data=Path(release).read_bytes()
        if sha(data)!=expected:
            raise ValueError('Release hash differs from reviewed SHA-256')
        if len(data)>20*1024*1024:
            raise ValueError('Release archive too large')
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            seen=set()
            for item in z.infolist():
                p=PurePosixPath(item.filename)
                if (p.is_absolute() or '..' in p.parts or p.parts[0]!=AID or item.filename in seen
                    or stat.S_ISLNK(item.external_attr>>16) or '\\' in item.filename):
                    raise ValueError('Unsafe archive member')
                seen.add(item.filename)
                if p.suffix.lower() in ('.conf','.ovpn','.key','.pem','.pyc') or p.name in ('credentials.json','auth.txt','preferences.json','status.json'):
                    raise ValueError('Potential private data in archive')
            if sum(i.file_size for i in z.infolist())>50*1024*1024 or z.testzip() is not None:
                raise ValueError('Invalid or oversized archive')
            node=ET.fromstring(z.read(AID+'/addon.xml'))
            version=node.get('version','')
            if node.tag!='addon' or node.get('id')!=AID or not re.fullmatch(r'\d+\.\d+\.\d+',version):
                raise ValueError('Unexpected add-on metadata')
            if tuple(map(int,version.split('.')))<=(2,0,1):
                raise ValueError('2.0.1 and older blocked pending security remediation and live testing')
            if Path(release).name!=f'{AID}-{version}.zip':
                raise ValueError('Archive filename does not match version')
            assets={n:z.read(AID+'/'+n) for n in ('icon.png','fanart.jpg','changelog.txt')}
        app=(node,version,data,assets)
    repo=ET.Element('addon',{'id':RID,'name':'Cloud Imperium | VPN Connect repository','version':RV,'provider-name':'Holly'})
    e=ET.SubElement(repo,'extension',{'point':'xbmc.addon.repository','name':'VPN Connect'})
    d=ET.SubElement(e,'dir',{'minversion':'20.0.0'})
    for k,v in [('info',base+'addons.xml'),('checksum',base+'addons.xml.sha256'),('datadir',base),('hashes','sha256')]:
        ET.SubElement(d,k).text=v
    m=ET.SubElement(repo,'extension',{'point':'xbmc.addon.metadata'})
    for k,v in [('summary','VPN Connect distribution'),('description','Independent VPN Connect add-on repository. Only reviewed releases should be published.'),('platform','all'),('license','MIT')]:
        ET.SubElement(m,k).text=v
    repo_zip=io.BytesIO()
    with zipfile.ZipFile(repo_zip,'w',zipfile.ZIP_DEFLATED) as z:
        z.writestr(RID+'/addon.xml',write_xml(repo))
    out.mkdir(parents=True)
    filelist={}
    def write(path,data):
        p=out/path
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(data)
        filelist[path]=data
    rp=f'{RID}/{RID}-{RV}.zip'
    write(rp,repo_zip.getvalue())
    catalog=ET.Element('addons')
    catalog.append(repo)
    if app:
        node,version,data,assets=app
        catalog.append(node)
        write(f'{AID}/{AID}-{version}.zip',data)
        for n,b in assets.items():
            write(f'{AID}/'+(f'changelog-{version}.txt' if n=='changelog.txt' else n),b)
    xml=write_xml(catalog)
    write('addons.xml',xml)
    write('addons.xml.sha256',(sha(xml)+'\n').encode())
    files=[(p,sha(b)) for p,b in filelist.items() if p.endswith('.zip')]
    write('SHA256SUMS',(''.join(f'{h}  {p}\n' for p,h in files)).encode())
    headers='/*\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n  Cache-Control: no-cache\n'
    for p,b in list(filelist.items()):
        if p.endswith('.zip'):
            headers+=f'/{p}\n  Content-SHA256: {base64.b64encode(hashlib.sha256(b).digest()).decode()}\n'
    write('_headers',headers.encode())
    status='Reviewed release: '+app[1] if app else 'No VPN add-on release available yet. Security review pending.'
    page=f'<!doctype html><html lang="en"><meta charset="utf-8"><title>VPN Connect repository</title><h1>VPN Connect repository</h1><p>{escape(status)}</p><p><a href="{rp}">Repository ZIP</a></p><p><a href="SHA256SUMS">SHA-256 checksums</a></p></html>'
    write('index.html',page.encode())
    print('Local static staging prepared:',out)

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-url',default='https://mrakyn.github.io/vpn-connect-kodi/')
    p.add_argument('--out',default='public')
    p.add_argument('--release',type=Path)
    p.add_argument('--approved-sha256')
    a=p.parse_args()
    if bool(a.release)!=bool(a.approved_sha256):
        p.error('Provide both --release and --approved-sha256, or neither')
    if a.approved_sha256 and not re.fullmatch(r'[a-f0-9]{64}',a.approved_sha256):
        p.error('Expected 64 lowercase hex characters')
    build(a.base_url,a.out,a.release,a.approved_sha256)
