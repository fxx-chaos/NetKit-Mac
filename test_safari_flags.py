"""Only synthetic samples. No real credentials, files, network or Safari calls."""
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("local_safari", Path(__file__).with_name("safari.py"))
s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(s)
REF = {"salt": "a"*48, "digest": hashlib.sha256(("a"*48+"|TW 1.1.1.1").encode()).hexdigest()}
DNS = "IP Address\t1.1.1.1\nTest Results\tFound 1 Server\n8.8.8.8\tGoogle LLC\tTaiwan, Taipei"
RTC = ("IPv4 Address\t1.1.1.1\nPublic IP Address\t1.1.1.1\nWebRTC Leak Test\t✓ No Leak\n"
       "Local IP Address\t-\nIPv6 Address\t-")


class TestFlags(unittest.TestCase):
    def fake(self, dns=DNS, rtc=RTC, addresses=True, changed=False, failed_vpn=False):
        clock=[0]
        def sleep(dt):
            clock[0]+=dt
        def safari(action, page, *args):
            if action == "start":
                return {"dns": "1", "rtc":"2"}[page]
            val=dns if page=="dns" else rtc
            return val(clock[0]) if callable(val) else val
        count=[0]
        def check():
            count[0]+=1
            if failed_vpn and count[0]>=10:
                raise s.Stopped("synthetic VPN change")
        second_ref={"salt":"b"*48} if changed else REF
        with patch.object(s, "reference", side_effect=[REF,second_ref]), patch.object(
                s, "check_vpn", side_effect=check), patch.object(s, "safari",side_effect=safari), patch.object(
                s.time, "monotonic", side_effect=lambda:clock[0]), patch.object(s.time, "sleep",side_effect=sleep):
            return s.run(addresses)
    def flags(self, r,d,**kw):
        x=self.fake(**kw)
        self.assertIs(x['rtcOK'],r)
        self.assertIs(x['resolverOK'],d)
        self.assertEqual(x['state'],'ok' if r and d else 'warn')
    def test_independent(self):
        self.flags(True,True)
        self.flags(True,False,dns=DNS.replace("Taiwan","other"))
        self.flags(True,False,dns=DNS.replace("Google LLC","other"))
        self.flags(True,False,dns=DNS.replace("1.1.1.1","192.0.2.9"))
        self.flags(False,True,rtc=RTC.replace("1.1.1.1","192.0.2.9",1))
        self.flags(False,True,rtc=RTC.replace("Public IP Address\t1.1.1.1","Public IP Address\t192.0.2.9"))
        self.flags(False,True,rtc=RTC.replace("✓ No Leak","Leak Detected"))
        self.flags(False,True,rtc=RTC.replace("IPv6 Address\t-","IPv6 Address\t2001:db8::1"))
        self.flags(False,True,rtc=RTC.replace("Local IP Address\t-","Local IP Address\t192.0.2.42"))
    def test_pending(self):
        self.flags(True,None,dns=DNS.replace("1 Server","2 Servers"))
        self.flags(True,None,dns=DNS.replace("Google LLC",""))
        self.flags(True,None,dns="")
        self.flags(None,True,rtc="")
        self.flags(None,True,rtc=RTC.replace("✓ No Leak","Checking"))
        self.flags(None,True,rtc=RTC.replace("Local IP Address\t-",""))
        self.flags(None,True,rtc=RTC.replace("Public IP Address\t1.1.1.1","Public IP Address\t-"))
        self.flags(None,None,rtc="",dns="")
    def test_unstable(self):
        x=self.fake(dns=lambda t:DNS.replace("Taipei",str(t)))
        self.assertIsNone(x["rtcOK"])
        self.assertIsNone(x["resolverOK"])
        self.assertNotIn("webRTC",x)
    def test_location_order(self):
        dns=DNS.replace("1 Server","2 Servers")+"\n1.0.0.1\tCloudflare\tJapan, Tokyo"
        data=self.fake(dns=dns)
        self.assertEqual(data["resolvers"], ["1.0.0.1","8.8.8.8"])
        self.assertEqual(data["resolverCountries"], {"1.0.0.1":"japan","8.8.8.8":"taiwan"})
        self.assertNotIn("resolverCountries",self.fake(dns=dns,addresses=False))
    def test_default(self):
        for dns in (DNS, "", DNS.replace("Taiwan","other")):
            self.assertEqual(set(self.fake(dns=dns,addresses=False)), {"state","headline","detail"})
    def test_invalidated(self):
        for dns in (DNS,""):
            for kw in (dict(changed=True),dict(failed_vpn=True)):
                with self.assertRaises(s.Stopped):
                    self.fake(dns=dns,**kw)

if __name__ == "__main__":
    unittest.main()
