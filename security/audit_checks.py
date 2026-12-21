"""Offline VPN Connect 2.0.1 audit; never calls real netfilter or VPN."""
import sys, tempfile, pathlib, os, stat, hashlib, zipfile, ast, unittest
from unittest.mock import patch, Mock
from pathlib import Path
from urllib.request import Request
from urllib.parse import urlsplit
archive=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as work:
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        names=z.namelist()
        assert len(names)==len(set(names))
        for info in z.infolist():
            p=pathlib.PurePosixPath(info.filename)
            assert not p.is_absolute() and '..' not in p.parts and p.parts[0]=='service.nordvpn.connect'
            assert not stat.S_ISLNK(info.external_attr>>16)
            assert not any(x in p.name for x in ('credentials.json','auth.txt','wireguard-active.conf','preferences.json'))
            assert p.suffix not in ('.conf','.ovpn','.pem','.key','.pyc')
        z.extractall(work)
    code=Path(work)/'service.nordvpn.connect'
    sys.path[:0]=[str(code),str(code/'tests')]
    from resources.lib.profile import prepare
    from resources.lib.wireguard import parse, import_profile
    from resources.lib.storage import atomic_bytes, private_dir, validate_credentials
    from resources.lib.nord import SafeRedirect, NordError, hostname
    from resources.lib.protection import Firewall, effective, plans
    from test_core import PROFILE
    from test_wireguard import PROFILE as WG_PROFILE
    from test_protection import FakeNetfilter
    from test_service import ServiceTests
    print('SHA256:',hashlib.sha256(archive.read_bytes()).hexdigest())
    print('PASS archive paths, duplicate names, symlinks, sensitive filenames')
    def rejects(label,fn,errors=(ValueError,NordError)):
        try: fn()
        except errors: print('PASS',label)
        else: raise AssertionError(label)
    for directive in ('up /tmp/noop','plugin /tmp/noop','script-security 2','config /tmp/noop','management 0.0.0.0 12345','compress lzo','ca /tmp/noop'):
        rejects('OVPN rejects '+directive.split()[0],lambda d=directive:prepare(PROFILE+'\n'+d,'de123.nordvpn.com','udp'))
    for option in ('PostUp = never-run','PreDown = never-run','SaveConfig = true'):
        rejects('WG rejects '+option.split()[0],lambda o=option:parse(WG_PROFILE.replace('[Peer]',o+'\n[Peer]')))
    rejects('WG rejects nonfull tunnel',lambda:parse(WG_PROFILE.replace('0.0.0.0/0, ::/0','10.0.0.0/8')))
    rejects('WG rejects local endpoint',lambda:parse(WG_PROFILE.replace('187.14.122.1','192.168.1.1')))
    rejects('hostname path traversal',lambda:hostname('../foobar'))
    rejects('credential newline',lambda:validate_credentials('dummy','dummy\nother'))
    req=Request('https://api.nordvpn.com/v1/servers')
    for target in ('http://api.nordvpn.com/x','https://example.invalid/x','https://api.nordvpn.com:444/x'):
        rejects('redirect '+target,lambda t=target:SafeRedirect().redirect_request(req,None,302,'',{},t))
    with tempfile.TemporaryDirectory() as work2:
        root=private_dir(Path(work2)/'private')
        atomic_bytes(root/'fake.txt',b'not a real credential')
        import_profile(root,'de123',WG_PROFILE)
        assert stat.S_IMODE(root.stat().st_mode)==0o700
        assert stat.S_IMODE((root/'fake.txt').stat().st_mode)==0o600
        assert stat.S_IMODE((root/'wireguard/de123.nordvpn.com.conf').stat().st_mode)==0o600
        print('PASS private directory and file mode')
        rules=plans(effective({'kill_switch':True}),[('1.1.1.1',51820,'udp')],[('eth0','192.168.1.0/24')],'wgvpnconn')
        assert rules[('iptables','filter')]['VC110_OUT'][-1]=='-j DROP'
        assert rules[('ip6tables','filter')]['VC1106_OUT'][-1]=='-j DROP'
        print('PASS default DROP in expected IPv4/IPv6 rules')
        print('FINDING unrestricted attached private LAN and endpoint exceptions (design)')
        class DriftedKernel(FakeNetfilter):
            def __call__(self,args,input=None,**kwargs):
                r=super().__call__(args,input=input,**kwargs)
                if input and input.startswith('*filter') and args[0]=='iptables-restore':
                    self.tables[('iptables','filter')]['VC110_OUT']=['-j RETURN']
                return r
        with patch.object(Firewall,'executable',side_effect=lambda n:n):
            fw=Firewall(root,DriftedKernel())
            from resources.lib.protection import ProtectionError
            try:
                fw.arm(effective({'kill_switch':True}),[('1.1.1.1',51820,'udp')],[],{'protocol':'wireguard'},None)
            except ProtectionError:
                assert not fw.verify()
                assert not fw.repair()
            else:
                raise AssertionError('drift not rejected')
            print('PASS SEC-01: installed rules differ from plan; verification rejects them')
    no_name=PROFILE.replace('verify-x509-name CN=de123.nordvpn.com\n','')
    assert 'verify-x509-name de123.nordvpn.com name' in prepare(no_name,'de123.nordvpn.com','udp')
    rejects('SEC-02: weak TLS minimum',lambda:prepare(PROFILE+'\ntls-version-min 1.0\n','de123.nordvpn.com','udp'))
    s=ServiceTests('test_failover_openvpn_cached_only')
    s.setUp()
    try:
        service=s.arm_failover()
        service.guard.verify.return_value=False
        service.guard.repair.return_value=False
        service.last_guard_check=-100
        service.state['state']='connected'
        service.tick()
        assert service.state['state']=='error'
        service.vpn.stop.assert_not_called()
        service.guard.repair.assert_called_once()
        service.guard.release.assert_not_called()
        print('PASS SEC-01b: unverified repair does not tear down VPN or release protections')
    finally:
        s.doCleanups()
    print('Audit complete; no actual packet capture, remote access or firewall modification.')
