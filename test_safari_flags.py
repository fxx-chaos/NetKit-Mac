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
    def test_independent_stability(self):
        x=self.fake(dns=lambda t:DNS.replace("Taipei",str(t)))
        self.assertIs(x["rtcOK"], True)
        self.assertEqual(x["webRTC"], "1.1.1.1")
        self.assertIsNone(x["resolverOK"])
        self.assertNotIn("resolvers",x)
        self.assertEqual(x["state"], "warn")
        y=self.fake(rtc=lambda t:RTC.replace("✓ No Leak",str(t)))
        self.assertIsNone(y["rtcOK"])
        self.assertNotIn("webRTC",y)
        self.assertIs(y["resolverOK"], True)
        self.assertEqual(y["resolvers"], ["8.8.8.8"])
        self.assertEqual(y["state"], "warn")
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

class TestWindows(unittest.TestCase):
    def exercise(self, auto=True, missing=None, changed=None, duplicate=False,
                 cleanup_error=False, vpn_error=False, late_rtc=False):
        self.log=[]
        clock=[0]
        def fake(action, page, deadline, win, marker):
            self.log.append((action, page, win, marker))
            if action == "start":
                if missing == page:
                    raise s.WindowUnavailable("missing")
                return "1" if page == "dns" or duplicate else "2"
            if action == "read":
                if changed == page:
                    raise s.WindowUnavailable("changed")
                if page == "rtc" and late_rtc and clock[0] < 20:
                    return ""
                return DNS if page == "dns" else RTC
            if cleanup_error:
                raise s.WindowUnavailable("changed during cleanup")
            return ""
        def sleep(dt):
            clock[0]+=dt
        def check():
            if vpn_error and clock[0] > 3:
                raise s.Stopped("VPN changed")
        with patch.object(s, "reference", return_value=REF), patch.object(
                s, "check_vpn", side_effect=check), patch.object(s, "safari", side_effect=fake), patch.object(
                s.time, "monotonic", side_effect=lambda:clock[0]), patch.object(s.time, "sleep",side_effect=sleep):
            return s.run(True, auto)
    def cleanup(self):
        return [event[1:] for event in self.log if event[0] == "finish"]
    def test_manual_retains_windows(self):
        self.assertEqual(self.exercise(auto=False)["state"], "ok")
        self.assertEqual(self.cleanup(), [])
        self.assertTrue(all(event[3] is None for event in self.log))
    def test_auto_tags_are_unique_and_bound(self):
        self.assertEqual(self.exercise()["state"], "ok")
        tags={p:tag for action,p,_,tag in self.log if action == "start"}
        self.assertNotEqual(tags["rtc"], tags["dns"])
        for action, page, win, tag in self.log:
            self.assertRegex(tag, "^[0-9a-f]{32}$")
            self.assertEqual(tag, tags[page])
            if action != "start":
                self.assertEqual(win, "2" if page=="rtc" else "1")
        self.assertEqual(self.cleanup(), [("rtc","2",tags["rtc"]),("dns","1",tags["dns"])])
    def test_unavailable_window_never_closed(self):
        for failure in ("missing","changed"):
            for page in ("dns","rtc"):
                reply=self.exercise(**{failure:page})
                self.assertEqual(reply["state"], "warn")
                self.assertIs(reply["rtcOK"], None if page=="rtc" else True)
                self.assertIs(reply["resolverOK"], None if page=="dns" else True)
                self.assertEqual([p for p,_,_ in self.cleanup()], ["rtc" if page=="dns" else "dns"])
                if failure == "changed":
                    self.assertEqual(sum(a=="read" and p==page for a,p,_,_ in self.log), 1)
    def test_slow_rtc_when_dns_unavailable(self):
        reply=self.exercise(missing="dns",late_rtc=True)
        self.assertIs(reply["rtcOK"], True)
        self.assertIsNone(reply["resolverOK"])
        self.assertNotIn("请核对两张 Safari 测试页。", reply["detail"])
    def test_read_timeout_isolated(self):
        with patch.object(s.subprocess,"run",side_effect=s.subprocess.TimeoutExpired("test",6)):
            with self.assertRaises(s.WindowUnavailable):
                s.safari("read","rtc",s.time.monotonic()+6,"1","a"*32)
    def test_ambiguous_no_cleanup(self):
        with self.assertRaises(s.Stopped):
            self.exercise(duplicate=True)
        self.assertEqual(self.cleanup(), [])
    def test_stop_and_cleanup(self):
        with self.assertRaises(s.Stopped):
            self.exercise(vpn_error=True)
        self.assertEqual(len(self.cleanup()),2)
        self.assertEqual(self.exercise(cleanup_error=True)["state"],"ok")
    def test_no_untagged_close(self):
        with patch.object(s.subprocess,"run") as proc:
            for win,marker in (("1",None),("1","wrong"),("invalid","a"*32),("0","a"*32)):
                with self.assertRaises(s.Stopped):
                    s.safari("finish","rtc",100,win,marker)
            proc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
