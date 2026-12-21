"""STUN 打洞规则核心纯逻辑回归测试(无外网/无设备依赖)。

运行方式(路由器或已安装依赖的环境):
    PYTHONPATH=/usr/bin/xiaobu-net python3 tests/test_stun_logic.py
或:
    PYTHONPATH=. python3 tests/test_stun_logic.py
"""
import unittest
from unittest import mock

from app import stun
from app import stun_cf as cf


class TestRelayDomains(unittest.TestCase):
    def test_relay_domains_derivation(self):
        self.assertEqual(
            stun._relay_domains("iptv.example.com", "example.com"),
            ("iptvipv4.example.com", "iptvipv6.example.com"),
        )
        self.assertEqual(
            stun._relay_domains("a.b.example.com", "example.com"),
            ("abipv4.example.com", "abipv6.example.com"),
        )
        self.assertEqual(
            stun._relay_domains("example.com", "example.com"),
            ("rootipv4.example.com", "rootipv6.example.com"),
        )

    def test_reserved_subdomains(self):
        self.assertTrue(stun._reserved_stun_domain("stun.example.com", "example.com"))
        self.assertTrue(stun._reserved_stun_domain("ipv6.example.com", "example.com"))
        self.assertTrue(stun._reserved_stun_domain("stun.sub.example.com", "example.com"))
        self.assertFalse(stun._reserved_stun_domain("iptv.example.com", "example.com"))

    def test_same_entry_domain_different_ports_allowed(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "remark": "A", "domain": "iptv.example.com", "entry_port": 443},
                {"id": "t2", "remark": "B", "domain": "iptv.example.com", "entry_port": 2053},
            ],
        }
        self.assertEqual(stun._relay_domain_conflict("iptv.example.com", cfg, tid="t1"), "")

    def test_entry_and_relay_domain_conflict(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "remark": "A", "domain": "tv.example.com", "entry_port": 443},
            ],
        }
        msg = stun._relay_domain_conflict("tvipv4.example.com", cfg)
        self.assertIn("冲突", msg)


class TestEntryPortAndKV(unittest.TestCase):
    def test_entry_port_validation(self):
        self.assertEqual(stun._norm_entry_port(443, True)[:2], (True, 443))
        self.assertEqual(stun._norm_entry_port(0, True)[:2], (True, 443))
        self.assertEqual(stun._norm_entry_port(8080, False)[:2], (True, 8080))
        self.assertEqual(stun._norm_entry_port(0, False)[:2], (True, 80))
        self.assertFalse(stun._norm_entry_port(8080, True)[0])
        self.assertEqual(stun._norm_entry_port(8443, True)[:2], (True, 8443))

    def test_kv_key(self):
        self.assertEqual(cf.tunnel_kv_key("iptv.example.com", 443), "tunnel:iptv.example.com:443")
        self.assertEqual(cf.tunnel_kv_key("iptv.example.com"), "tunnel:iptv.example.com")

    def test_kv_value_fields(self):
        old_cfg = stun._cfg
        stun._cfg = {"cloudflare": {"zone_name": "example.com"}}
        try:
            t = {
                "domain": "iptv.example.com",
                "https": True,
                "entry_port": 2053,
                "ipv6_source": "wan",
                "ipv6_ext_port": 56794,
            }
            rt = {
                "public_port": 21539,
                "public_ip": "36.102.101.92",
                "last_change": 123,
                "ipv6": "240e:318::1",
            }
            v = stun._kv_value_for(t, rt)
            self.assertEqual(v["port"], 21539)
            self.assertEqual(v["scheme"], "https")
            self.assertEqual(v["entry_port"], 2053)
            self.assertEqual(v["ipv4_host"], "iptvipv4.example.com")
            self.assertEqual(v["ipv6_host"], "iptvipv6.example.com")
            self.assertEqual(v["ipv6_port"], 56794)
            self.assertEqual(v["ipv6_scheme"], "https")

            t2 = dict(t)
            t2.pop("ipv6_source")
            t2["https"] = False
            v2 = stun._kv_value_for(t2, rt)
            self.assertEqual(v2["ipv6_host"], "")
            self.assertEqual(v2["ipv6_port"], 0)
            self.assertEqual(v2["scheme"], "http")
        finally:
            stun._cfg = old_cfg


class TestCloudflarePublic(unittest.TestCase):
    def test_legacy_domains_removed_and_primary_relay_derived(self):
        cfg = stun._merge_cfg({
            "cloudflare": {
                "zone_name": "example.com",
                "token": "t",
                "zone_id": "z",
                "account_id": "a",
                "kv_namespace_id": "k",
                "go_domain": "stun.example.com",
                "ipv6_domain": "ipv6.example.com",
            },
            "tunnels": [
                {"id": "t1", "enabled": True, "domain": "iptv.example.com", "ipv6_source": "wan"},
            ],
        })
        self.assertEqual(cfg["cloudflare"]["go_domain"], "")
        self.assertEqual(cfg["cloudflare"]["ipv6_domain"], "")
        pub = stun._cloudflare_public(cfg)
        self.assertEqual(pub["go_domain"], "iptvipv4.example.com")
        self.assertEqual(pub["ipv6_domain"], "iptvipv6.example.com")


class TestRelayCleanup(unittest.TestCase):
    def test_cleanup_deletes_unused_relay_records(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "new.example.com", "ipv6_source": "wan"},
            ],
        }
        with mock.patch.object(stun.cf, "delete_managed_record") as m:
            stun._cleanup_relay_dns_for_rule("token", "zone", cfg, "old.example.com")
        names = [c.args[2] for c in m.call_args_list]
        self.assertEqual(names, ["oldipv4.example.com", "oldipv6.example.com"])

    def test_cleanup_keeps_relay_used_by_other_rules(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "iptv.example.com", "entry_port": 443, "ipv6_source": "wan"},
                {"id": "t2", "domain": "iptv.example.com", "entry_port": 2053},
            ],
        }
        with mock.patch.object(stun.cf, "delete_managed_record") as m:
            stun._cleanup_relay_dns_for_rule("token", "zone", cfg, "iptv.example.com")
        self.assertEqual(m.call_count, 0)

    def test_cleanup_removes_ipv6_record_when_no_v6_rule_left(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "iptv.example.com", "entry_port": 443},
            ],
        }
        with mock.patch.object(stun.cf, "delete_managed_record") as m:
            stun._cleanup_relay_dns_for_rule("token", "zone", cfg, "iptv.example.com")
        names = [c.args[2] for c in m.call_args_list]
        self.assertEqual(names, ["iptvipv6.example.com"])


class TestIPv6Validation(unittest.TestCase):
    def test_allows_same_ipv6_and_rejects_conflict(self):
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "tv.example.com", "ipv6_source": "manual", "ipv6": "240e::1"},
            ],
        }

        class Body:
            domain = "iptv.example.com"
            ipv6_source = "manual"
            ipv6_iface = ""
            ipv6_index = -1
            ipv6_item_id = ""
            ipv6 = "240e::2"

        # 不同入口域名的中转域名不同 -> 不冲突
        ok, msg, fields, ip6 = stun._validate_ipv6_tunnel(Body(), cfg, tid="t2")
        self.assertTrue(ok, msg)
        self.assertEqual(ip6, "240e::2")

        # 与同中转域名的其他规则 IPv6 不一致 -> 拒绝
        cfg2 = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "iptv.example.com", "ipv6_source": "manual", "ipv6": "240e::1"},
            ],
        }
        ok2, msg2, _f, _ip = stun._validate_ipv6_tunnel(Body(), cfg2, tid="t2")
        self.assertFalse(ok2)
        self.assertIn("其他 IPv6 地址", msg2)


class TestHealthCheck(unittest.TestCase):
    def _run(self, tcp_ok, listen_ok=True, sync_error=""):
        t = {
            "id": "_test_health_tid",
            "enabled": True,
            "target_host": "192.168.1.1",
            "target_port": 1234,
            "https": False,
            "bind_port": 46864,
        }
        rt = {
            "status": "运行中",
            "pid": 12345,
            "bind_port": 46864,
            "sync_error": sync_error,
        }

        def fake_update(tid, **kw):
            rt.update(kw)

        with mock.patch.object(stun, "_pid_alive", return_value=True), \
             mock.patch.object(stun, "_is_local_listen", return_value=listen_ok), \
             mock.patch.object(stun, "_tcp_probe", return_value=(tcp_ok, "" if tcp_ok else "连接被拒绝")), \
             mock.patch.object(stun, "_rt_update", side_effect=fake_update), \
             mock.patch.object(stun, "_rt_get", return_value=rt):
            stun._health_check_tunnel(t, rt)
        return rt

    def test_health_ok(self):
        rt = self._run(True)
        self.assertTrue(rt["health_ok"])
        self.assertEqual(rt["health_error"], "")

    def test_target_unreachable_marks_unhealthy(self):
        rt = self._run(False)
        self.assertFalse(rt["health_ok"])
        self.assertIn("内网目标", rt["health_error"])

    def test_local_listen_missing_marks_unhealthy(self):
        rt = self._run(True, listen_ok=False)
        self.assertFalse(rt["health_ok"])
        self.assertIn("未监听", rt["health_error"])

    def test_cf_sync_error_marks_unhealthy(self):
        rt = self._run(True, sync_error="HTTP 500")
        self.assertFalse(rt["health_ok"])
        self.assertIn("Cloudflare", rt["health_error"])


class TestHealthAutoRestart(unittest.TestCase):
    def _call(self, rt, natmap_bad=True, now=1000):
        tunnel = {
            "id": "tid-health",
            "remark": "NAS",
            "domain": "nas.example.com",
            "enabled": True,
        }
        calls = {"kill": [], "log": []}

        def fake_update(tid, **kw):
            rt.update(kw)

        with mock.patch.object(stun, "_rt_update", side_effect=fake_update), \
             mock.patch.object(stun, "_kill_pid", side_effect=lambda p: calls["kill"].append(p)), \
             mock.patch.object(stun, "_save_state"), \
             mock.patch.object(stun, "_log", side_effect=lambda m: calls["log"].append(m)):
            restarted = stun._restart_unhealthy_tunnel_if_needed(tunnel, rt, natmap_bad, now)
        return restarted, calls

    def test_restarts_after_threshold_and_clears_public_mapping(self):
        rt = {
            "status": "运行中",
            "pid": 1234,
            "bind_port": 46864,
            "public_ip": "1.2.3.4",
            "public_port": 22375,
            "health_ok": False,
            "health_error": "本地绑定端口 46864 未监听",
        }
        restarted, calls = self._call(rt, True, now=1000)
        self.assertFalse(restarted)
        self.assertEqual(rt.get("health_fail_count"), 1)
        self.assertEqual(calls["kill"], [])

        restarted, calls = self._call(rt, True, now=1010)
        self.assertTrue(restarted)
        self.assertEqual(calls["kill"], [1234])
        self.assertEqual(rt["pid"], 0)
        self.assertEqual(rt["status"], "重连中")
        self.assertEqual(rt["public_ip"], "")
        self.assertEqual(rt["public_port"], 0)
        self.assertEqual(rt["health_fail_count"], 0)
        self.assertEqual(rt["health_restart_count"], 1)
        self.assertEqual(rt["health_restart_at"], 1010)

    def test_target_unreachable_does_not_restart_natmap(self):
        rt = {
            "status": "运行中",
            "pid": 1234,
            "public_port": 22375,
            "health_ok": False,
            "health_error": "内网目标 192.168.1.2:5666 不可达（连接超时）",
            "health_fail_count": 3,
        }
        for now in (1000, 1010, 1020):
            restarted, calls = self._call(rt, False, now=now)
            self.assertFalse(restarted)
            self.assertEqual(calls["kill"], [])
        self.assertEqual(rt.get("health_fail_count"), 0)

    def test_cooldown_blocks_immediate_repeat_restart(self):
        rt = {
            "status": "运行中",
            "pid": 2222,
            "public_port": 22376,
            "health_ok": False,
            "health_error": "本地绑定端口 46865 未监听",
            "health_restart_at": 1000,
            "health_restart_count": 1,
        }
        restarted, calls = self._call(rt, True, now=1030)
        self.assertFalse(restarted)
        restarted, calls = self._call(rt, True, now=1030)
        self.assertFalse(restarted)
        self.assertEqual(calls["kill"], [])

        restarted, calls = self._call(rt, True, now=1070)
        self.assertTrue(restarted)
        self.assertEqual(calls["kill"], [2222])
        self.assertEqual(rt["health_restart_count"], 2)

    def test_healthy_resets_counters(self):
        rt = {
            "status": "运行中",
            "pid": 1234,
            "health_ok": True,
            "health_fail_count": 2,
            "health_restart_count": 2,
        }
        restarted, calls = self._call(rt, False, now=1000)
        self.assertFalse(restarted)
        self.assertEqual(calls["kill"], [])
        self.assertEqual(rt.get("health_fail_count"), 0)
        self.assertEqual(rt.get("health_restart_count"), 0)


class TestWanChangeRestart(unittest.TestCase):
    def _reset(self):
        cfg = {
            "tunnels": [
                {"id": "t1", "enabled": True},
                {"id": "t2", "enabled": False},
                {"id": "t3", "enabled": True},
            ],
        }
        rts = {
            "t1": {
                "pid": 123,
                "status": "运行中",
                "public_ip": "1.2.3.4",
                "public_port": 25455,
                "ip4p": "2001::1",
                "kv_port": 25455,
                "started_at": 100,
                "next_start_at": 200,
                "next_retry_at": 300,
                "sync_error": "旧错误",
                "last_error": "旧错误",
                "health_ok": True,
                "health_error": "",
                "health_fail_count": 2,
                "health_checked": 100,
            },
            "t2": {
                "pid": 0,
                "status": "已停止",
                "public_ip": "5.6.7.8",
                "public_port": 12345,
            },
            "t3": {
                "pid": 0,
                "status": "打孔中",
                "public_ip": "9.9.9.9",
                "public_port": 23456,
                "started_at": 400,
            },
        }
        killed = []

        def fake_get(tid):
            return rts.setdefault(tid, {})

        def fake_update(tid, **kw):
            rts.setdefault(tid, {}).update(kw)

        with mock.patch.object(stun, "_rt_get", side_effect=fake_get), \
             mock.patch.object(stun, "_rt_update", side_effect=fake_update), \
             mock.patch.object(stun, "_kill_pid", side_effect=lambda p: killed.append(p)):
            count = stun._reset_tunnels_for_wan_change(cfg, now=1000)
        return count, rts, killed

    def test_resets_enabled_tunnels_and_clears_stale_public_mapping(self):
        count, rts, killed = self._reset()
        self.assertEqual(count, 2)
        self.assertEqual(killed, [123])
        for tid in ("t1", "t3"):
            rt = rts[tid]
            self.assertEqual(rt["pid"], 0)
            self.assertEqual(rt["status"], "重连中")
            self.assertEqual(rt["public_ip"], "")
            self.assertEqual(rt["public_port"], 0)
            self.assertEqual(rt["ip4p"], "")
            self.assertEqual(rt["kv_port"], 0)
            self.assertEqual(rt["started_at"], 0)
            self.assertEqual(rt["next_start_at"], 0)
            self.assertEqual(rt["next_retry_at"], 0)
            self.assertEqual(rt["sync_error"], "")
            self.assertEqual(rt["last_error"], "")
            self.assertIsNone(rt["health_ok"])
            self.assertEqual(rt["health_fail_count"], 0)
            self.assertEqual(rt["health_checked"], 1000)
        # 停用规则不动
        self.assertEqual(rts["t2"]["public_ip"], "5.6.7.8")
        self.assertEqual(rts["t2"]["pid"], 0)

    def test_reset_then_other_tunnel_is_considered_punching(self):
        _count, rts, _killed = self._reset()
        rts["t1"].update(pid=555, status="打孔中")
        with mock.patch.object(stun, "_rt", rts):
            self.assertTrue(stun._other_tunnel_punching("t3"))


class TestStopClearsPublicMapping(unittest.TestCase):
    def test_stop_clears_stale_public_mapping(self):
        rt = {
            "pid": 0,
            "status": "运行中",
            "bind_port": 0,
            "public_ip": "1.2.3.4",
            "public_port": 25455,
            "ip4p": "2001::1",
            "kv_port": 25455,
            "started_at": 123,
            "health_ok": True,
            "health_fail_count": 2,
        }
        tunnel = {"id": "t1", "enabled": True, "bind_port": 0}

        def fake_update(tid, **kw):
            rt.update(kw)

        with mock.patch.object(stun, "_rt_get", return_value=rt), \
             mock.patch.object(stun, "_rt_update", side_effect=fake_update), \
             mock.patch.object(stun, "_save_state"):
            stun._stop_tunnel(tunnel)
        self.assertEqual(rt["status"], "已停止")
        self.assertEqual(rt["public_ip"], "")
        self.assertEqual(rt["public_port"], 0)
        self.assertEqual(rt["ip4p"], "")
        self.assertEqual(rt["kv_port"], 0)
        self.assertEqual(rt["started_at"], 0)
        self.assertIsNone(rt["health_ok"])
        self.assertEqual(rt["health_fail_count"], 0)


class TestForceOverwriteDns(unittest.TestCase):
    def _fake_req(self, calls):
        def _req(token, method, path, body=None):
            calls.append((method, path, body))
            return 200, {"success": True, "result": {"id": "x"}}
        return _req

    def test_ensure_ipv6_overwrite_replaces_existing_records(self):
        recs = [
            {"id": "a1", "type": "A", "content": "1.2.3.4", "proxied": False, "comment": ""},
            {"id": "aaaa1", "type": "AAAA", "content": "240e::old", "proxied": False, "ttl": 60, "comment": ""},
            {"id": "aaaa2", "type": "AAAA", "content": "240e::old2", "proxied": False, "ttl": 60, "comment": "managed by xiaobu-stun"},
            {"id": "cname", "type": "CNAME", "content": "x.example.com", "proxied": False, "comment": ""},
        ]
        calls = []
        with mock.patch.object(cf, "list_dns_records", return_value=recs), \
             mock.patch.object(cf, "_req", side_effect=self._fake_req(calls)):
            changed = cf.ensure_ipv6_record("t", "z", "240e::new", "wg.example.com", overwrite=True)
        self.assertTrue(changed)
        dels = [p for m, p, _b in calls if m == "DELETE"]
        self.assertIn("/zones/z/dns_records/a1", dels)
        self.assertIn("/zones/z/dns_records/cname", dels)
        self.assertIn("/zones/z/dns_records/aaaa1", dels)
        self.assertNotIn("/zones/z/dns_records/aaaa2", dels)
        puts = [(p, b) for m, p, b in calls if m == "PUT"]
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0][0], "/zones/z/dns_records/aaaa2")
        self.assertEqual(puts[0][1]["type"], "AAAA")
        self.assertEqual(puts[0][1]["content"], "240e::new")
        self.assertFalse(puts[0][1]["proxied"])

    def test_ensure_ipv6_overwrite_creates_when_empty(self):
        calls = []
        with mock.patch.object(cf, "list_dns_records", return_value=[]), \
             mock.patch.object(cf, "_req", side_effect=self._fake_req(calls)):
            changed = cf.ensure_ipv6_record("t", "z", "240e::new", "wg.example.com", overwrite=True)
        self.assertTrue(changed)
        self.assertEqual([(m, p) for m, p, _b in calls], [("POST", "/zones/z/dns_records")])
        self.assertEqual(calls[0][2]["content"], "240e::new")

    def test_ensure_entry_dns_overwrite_deletes_conflicts(self):
        recs = [
            {"id": "old_a", "type": "A", "content": "1.2.3.4", "proxied": False, "comment": ""},
            {"id": "old_aaaa", "type": "AAAA", "content": "240e::old", "proxied": False, "comment": ""},
        ]
        calls = []
        with mock.patch.object(cf, "list_dns_records", return_value=recs), \
             mock.patch.object(cf, "_req", side_effect=self._fake_req(calls)):
            cf.ensure_entry_dns("t", "z", "wg.example.com", overwrite=True)
        dels = sorted(p for m, p, _b in calls if m == "DELETE")
        self.assertEqual(dels, ["/zones/z/dns_records/old_a", "/zones/z/dns_records/old_aaaa"])
        posts = [(p, b) for m, p, b in calls if m == "POST"]
        self.assertEqual(len(posts), 1)
        self.assertEqual(posts[0][1]["content"], cf.DUMMY_ORIGIN_IP)
        self.assertTrue(posts[0][1]["proxied"])


class TestEditDomainCertSync(unittest.TestCase):
    def _run_apply(self, old_domain, new_domain, enabled=True, https=True):
        cfg = {
            "cloudflare": {
                "zone_name": "example.com",
                "token": "tok",
                "zone_id": "zone",
                "account_id": "acct",
                "kv_namespace_id": "ns",
            },
            "tunnels": [
                {
                    "id": "t1",
                    "remark": "NAS",
                    "domain": new_domain,
                    "target_host": "192.168.1.2",
                    "target_port": 5666,
                    "https": https,
                    "entry_port": 443,
                    "enabled": enabled,
                    "ipv6_source": "wan",
                },
            ],
        }
        old = {
            "domain": old_domain,
            "https": https,
            "entry_port": 443,
            "enabled": True,
            "target_host": "192.168.1.2",
            "target_port": 5666,
        }
        calls = []
        patches = [
            mock.patch.object(stun, "_load_cfg", return_value=cfg),
            mock.patch.object(stun, "_cf_ready", return_value=True),
            mock.patch.object(stun, "_cf_ctx", return_value=("tok", "zone", "acct", "ns", "go")),
            mock.patch.object(stun.cf, "ensure_entry_dns"),
            mock.patch.object(stun.cf, "ensure_worker_route"),
            mock.patch.object(stun.cf, "kv_delete"),
            mock.patch.object(stun.cf, "delete_entry_dns"),
            mock.patch.object(stun.cf, "delete_worker_route"),
            mock.patch.object(stun, "_cleanup_stun_certs_for_rule",
                              side_effect=lambda c, d: calls.append(("clean_cert", d))),
            mock.patch.object(stun, "_cleanup_relay_dns_for_rule",
                              side_effect=lambda t, z, c, d: calls.append(("clean_dns", d))),
            mock.patch.object(stun, "_ensure_stun_certs",
                              side_effect=lambda t, z: calls.append(("ensure_cert", z))),
            mock.patch.object(stun, "_sync_v6_firewall"),
            mock.patch.object(stun, "_sync_https_proxy"),
            mock.patch.object(stun, "_firewall_close"),
            mock.patch.object(stun, "_delete_kv_for_tunnel"),
            mock.patch.object(stun, "_cleanup_ipv6_record_if_unused"),
            mock.patch.object(stun, "_rt_get", return_value={"pid": 0}),
            mock.patch.object(stun, "_rt_update"),
            mock.patch.object(stun, "_save_state"),
            mock.patch.object(stun, "_start_tunnel", return_value=True),
            mock.patch.object(stun, "_update_cloudflare_for_tunnel"),
        ]
        for p in patches:
            p.start()
        try:
            stun._apply_tunnel_update_async("t1", old, need_restart=(old_domain != new_domain),
                                           overwrite_dns=False)
        finally:
            for p in reversed(patches):
                p.stop()
        return calls

    def test_domain_change_deletes_old_cert_and_requests_new_cert(self):
        calls = self._run_apply("old.example.com", "new.example.com")
        self.assertIn(("clean_cert", "old.example.com"), calls)
        self.assertIn(("clean_dns", "old.example.com"), calls)
        self.assertIn(("ensure_cert", "example.com"), calls)
        self.assertLess(calls.index(("clean_cert", "old.example.com")),
                        calls.index(("ensure_cert", "example.com")))

    def test_domain_change_disabled_still_deletes_old_cert_without_issuing(self):
        calls = self._run_apply("old.example.com", "new.example.com", enabled=False)
        self.assertIn(("clean_cert", "old.example.com"), calls)
        self.assertNotIn(("ensure_cert", "example.com"), calls)

    def test_domain_change_http_only_deletes_old_cert_without_issuing(self):
        calls = self._run_apply("old.example.com", "new.example.com", https=False)
        self.assertIn(("clean_cert", "old.example.com"), calls)
        self.assertNotIn(("ensure_cert", "example.com"), calls)

    def test_same_domain_port_edit_keeps_cert(self):
        calls = self._run_apply("same.example.com", "same.example.com")
        self.assertNotIn(("clean_cert", "same.example.com"), calls)
        self.assertNotIn(("ensure_cert", "example.com"), calls)


class TestCertCleanupInUse(unittest.TestCase):
    def _run(self, uci_out, nginx_map=None, uci_ok=True, extra_tunnels=None):
        import tempfile
        from pathlib import Path
        cfg = {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [
                {"id": "t1", "domain": "new.example.com", "enabled": True,
                 "https": True, "ipv6_source": "wan"},
            ] + (extra_tunnels or []),
        }
        calls = []
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for rel, text in (nginx_map or {}).items():
                p = root / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text, encoding="utf-8")
            with mock.patch.object(stun.system, "run", return_value=(uci_ok, uci_out)), \
                 mock.patch.object(stun, "NGINX_CONF_DIR", td), \
                 mock.patch.object(stun, "NGINX_HTTPS_CONF", str(root / "xiaobu-stun-https.conf")), \
                 mock.patch.object(stun, "_log"), \
                 mock.patch("app.cert.delete_stun_certs_local",
                            side_effect=lambda ds: calls.append(list(ds)) or list(ds)) as _m:
                stun._cleanup_stun_certs_for_rule(cfg, "old.example.com")
        return calls

    def test_reverse_proxy_cert_in_use_skips_only_that_domain(self):
        uci = "xiaobunet.@rprule[0].cert='oldipv4.example.com'"
        calls = self._run(uci)
        self.assertEqual(calls, [["oldipv6.example.com"]])

    def test_nginx_cert_in_use_skips_deletion(self):
        calls = self._run(
            "",
            nginx_map={
                "xiaobu-net-rp/rules.conf":
                    "ssl_certificate /etc/ssl/xiaobu/oldipv4.example.com.crt;\n",
            },
        )
        self.assertEqual(calls, [["oldipv6.example.com"]])

    def test_stun_own_nginx_conf_does_not_block_cleanup(self):
        calls = self._run(
            "",
            nginx_map={
                "xiaobu-stun-https.conf":
                    "ssl_certificate /etc/ssl/xiaobu/oldipv4.example.com.crt;\n",
            },
        )
        self.assertEqual(calls, [["oldipv4.example.com", "oldipv6.example.com"]])

    def test_uci_failure_skips_cleanup_conservatively(self):
        calls = self._run("", uci_ok=False)
        self.assertEqual(calls, [])

    def test_other_stun_rule_keeps_shared_cert(self):
        calls = self._run(
            "",
            extra_tunnels=[{"id": "t2", "domain": "old.example.com", "enabled": True,
                            "https": True, "ipv6_source": "wan"}],
        )
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
