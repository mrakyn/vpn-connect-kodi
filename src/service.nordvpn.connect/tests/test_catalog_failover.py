import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from resources.lib import catalog,failover,nord
from resources.lib.wireguard import import_profile,load_profile
from test_live_best import DE,K,P,Q,profile,server

class CatalogTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)

    def test_paginated_catalog_and_cache(self):
        rows=[[server("de1.nordvpn.com"),server("de2.nordvpn.com")],[server("de3.nordvpn.com")]]
        with patch.object(catalog,"PAGE",2),patch.object(catalog,"request",side_effect=rows) as api:
            data,complete,stale=catalog.country_servers(self.root,"wireguard",81)
        self.assertEqual(len(data),3); self.assertTrue(complete); self.assertFalse(stale)
        self.assertEqual(api.call_args_list[1].args[3],2)
        with patch.object(catalog,"request") as api:
            self.assertEqual(catalog.country_servers(self.root,"wireguard",81)[0],data)
            api.assert_not_called()
        with patch.object(catalog,"request",side_effect=nord.NordError("offline")):
            self.assertTrue(catalog.country_servers(self.root,"wireguard",81,force=True)[2])

    def test_repeated_offset_fallback_limit(self):
        first=[server("de1.nordvpn.com"),server("de2.nordvpn.com")]
        more=first+[server("de3.nordvpn.com")]
        with patch.object(catalog,"PAGE",2),patch.object(catalog,"request",side_effect=[first,first,more]):
            rows,complete,_=catalog.country_servers(self.root,"wireguard",81)
        self.assertEqual(len(rows),3); self.assertTrue(complete)

    def test_repeated_offset_partial_reported(self):
        first=[server("de1.nordvpn.com"),server("de2.nordvpn.com")]
        with patch.object(catalog,"PAGE",2),patch.object(catalog,"request",return_value=first):
            rows,complete,_=catalog.country_servers(self.root,"wireguard",81)
        self.assertEqual(len(rows),2); self.assertFalse(complete)

    def test_online_standard_and_country_validated(self):
        rows=[server("de1.nordvpn.com"),server("de2.nordvpn.com",group="special"),
              server("de3.nordvpn.com",station="192.168.1.1"),
              server("de4.nordvpn.com",status="offline"),server("de5.nordvpn.com",public="invalid")]
        with patch.object(catalog,"request",return_value=rows):
            out=catalog.recommendations("wireguard",81)
        self.assertEqual([x["host"] for x in out],["de1.nordvpn.com"])

    def test_generation_only_endpoint_and_public_change(self):
        import_profile(self.root,"de1",profile("de1.nordvpn.com"))
        target=catalog.entry(server("de2.nordvpn.com",public=Q),"wireguard",81)
        name=catalog.generated_profile(self.root,"de1",target)
        self.assertEqual(name,"de2.nordvpn.com")
        a=load_profile(self.root,"de1"); b=load_profile(self.root,name)
        self.assertEqual({k:v for k,v in a.items() if k not in ("endpoint","public")},
                         {k:v for k,v in b.items() if k not in ("endpoint","public")})
        self.assertEqual(b["public"],Q); self.assertEqual(b["endpoint"],"1.1.1.1")
        self.assertEqual((self.root/"wireguard"/(name+".conf")).stat().st_mode & 0o777,0o600)
        self.assertEqual(catalog.generated_profile(self.root,"de1",target),name)

    def test_existing_profile_never_overwritten(self):
        import_profile(self.root,"de1",profile("de1.nordvpn.com"))
        import_profile(self.root,"de2",profile("de2.nordvpn.com"))
        old=(self.root/"wireguard"/"de2.nordvpn.com.conf").read_bytes()
        target=catalog.entry(server("de2.nordvpn.com",public=Q),"wireguard",81)
        with self.assertRaisesRegex(ValueError,"wg_existing_conflict"):
            catalog.generated_profile(self.root,"de1",target)
        self.assertEqual((self.root/"wireguard"/"de2.nordvpn.com.conf").read_bytes(),old)

    def test_seed_psk_rejected(self):
        import_profile(self.root,"de1",profile("de1.nordvpn.com")+f"PresharedKey = {Q}\n")
        target=catalog.entry(server("de2.nordvpn.com",public=Q),"wireguard",81)
        with self.assertRaisesRegex(ValueError,"wg_seed_unsupported"):
            catalog.generated_profile(self.root,"de1",target)

    def test_prepare_wireguard_backups_only_same_country(self):
        import_profile(self.root,"de1",profile("de1.nordvpn.com"))
        target={"host":"de1.nordvpn.com","country":"Germany","protocol":"wireguard"}
        rows=[catalog.entry(server("de2.nordvpn.com",public=Q),"wireguard",81)]
        with patch.object(catalog,"country_for_host",return_value=DE),patch.object(catalog,"recommendations",return_value=rows) as rec:
            out=failover.prepare(self.root,target)
        rec.assert_called_once_with("wireguard",81,12)
        self.assertEqual(out[0]["target"]["host"],"de2.nordvpn.com")
        self.assertEqual(out[0]["endpoints"],[("1.1.1.1",51820,"udp")])
        self.assertNotIn(K,str(out))
