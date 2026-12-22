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
    def _call(self, rt, natmap_bad=True, now=1000, batch=False):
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
             mock.patch.object(stun, "_natmap_diag_text", return_value="诊断信息"), \
             mock.patch.object(stun, "_log", side_effect=lambda m: calls["log"].append(m)):
            restarted = stun._restart_unhealthy_tunnel_if_needed(tunnel, rt, natmap_bad, now, batch=batch)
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

    def test_first_failure_and_restart_logs_include_diagnostic(self):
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
        self.assertTrue(any("健康检查失败 1/2" in m and "诊断信息" in m for m in calls["log"]))
        restarted, calls = self._call(rt, True, now=1010)
        self.assertTrue(restarted)
        self.assertTrue(any("自动重启 natmap" in m and "诊断信息" in m for m in calls["log"]))

    def test_batch_restart_uses_waiting_status(self):
        rt = {
            "status": "运行中",
            "pid": 1234,
            "bind_port": 46864,
            "health_ok": False,
            "health_error": "本地绑定端口 46864 未监听",
        }
        self._call(rt, True, now=1000, batch=True)
        self.assertFalse(rt.get("health_fail_count") == 0)
        restarted, calls = self._call(rt, True, now=1010, batch=True)
        self.assertTrue(restarted)
        self.assertEqual(rt["status"], "等待启动")
        self.assertEqual(rt["next_start_at"], 1011)
        self.assertTrue(any("批量恢复队列" in m for m in calls["log"]))


class TestNatmapDiag(unittest.TestCase):
    def test_local_tcp_socket_summary_parses_proc(self):
        data = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 96190C0A:B710 060606DF:0050 01 00000000:00000000 00:00000000 00000000     0        0 1\n"
        )
        with mock.patch("builtins.open", mock.mock_open(read_data=data)):
            text = stun._local_tcp_sockets_for_port(46864)
        self.assertIn("10.12.25.150:46864->223.6.6.6:80 ESTABLISHED", text)

    def test_conntrack_summary_parses(self):
        data = (
            "ipv4     2 tcp      6 7435 ESTABLISHED src=10.12.25.150 dst=223.6.6.6 "
            "sport=44343 dport=80 packets=76 bytes=6180 src=223.6.6.6 dst=10.12.25.150 "
            "sport=80 dport=44343 packets=39 bytes=7808 [ASSURED] mark=0 zone=0 use=2\n"
        )
        with mock.patch("builtins.open", mock.mock_open(read_data=data)):
            text = stun._conntrack_diag_for_port(44343)
        self.assertIn("10.12.25.150:44343->223.6.6.6:80 ESTABLISHED", text)
        self.assertIn("pkt=76 bytes=6180", text)

    def test_diag_text_contains_key_fields(self):
        tunnel = {"id": "tid1", "remark": "NAS", "bind_port": 46864}
        rt = {
            "pid": 1234,
            "status": "运行中",
            "bind_port": 46864,
            "public_ip": "1.2.3.4",
            "public_port": 22375,
            "health_error": "本地绑定端口 46864 未监听",
        }
        cfg = {"settings": {
            "http_keepalive": "223.6.6.6:80",
            "keepalive": 10,
            "wan_iface": "pppoe-PPPOE",
        }}
        with mock.patch.object(stun, "_pid_alive", return_value=True), \
             mock.patch.object(stun, "_local_tcp_sockets_for_port", return_value="无socket"), \
             mock.patch.object(stun, "_conntrack_diag_for_port", return_value="无记录"), \
             mock.patch.object(stun, "_natmap_log_tail", return_value="Start TCP keep-alive service failed."):
            text = stun._natmap_diag_text(tunnel, rt, cfg)
        for want in (
            "规则=NAS", "pid=1234(存活)", "状态=运行中", "绑定端口=46864",
            "公网映射=1.2.3.4:22375", "保活目标=223.6.6.6:80", "间隔=10s",
            "本地TCP=无socket", "conntrack=无记录",
            "natmap日志尾=Start TCP keep-alive service failed.",
        ):
            self.assertIn(want, text)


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


class TestIpv6ExtPortSameAsTarget(unittest.TestCase):
    def _cfg(self):
        return {
            "cloudflare": {"zone_name": "bxwjn.cn"},
            "tunnels": [
                {
                    "id": "t1", "remark": "NAS", "domain": "nas.bxwjn.cn",
                    "target_host": "192.168.1.2", "target_port": 5666,
                    "https": True, "enabled": True, "ipv6_source": "item",
                    "ipv6_item_id": "04ea3690", "ipv6_ext_port": 60326,
                },
            ],
            "ipv6_forwards": [],
        }

    def test_ensure_prefers_target_port_when_missing(self):
        cfg = self._cfg()
        t = {"id": "t2", "target_port": 4567, "ipv6_source": "item", "ipv6_item_id": "x"}
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318::2"), \
             mock.patch.object(stun, "_ipv6_target_port_available", return_value=(True, "")):
            p = stun._ensure_tunnel_ipv6_port(t, cfg, "240e:318::2", strict_target=True)
        self.assertEqual(p, 4567)
        self.assertEqual(t["ipv6_ext_port"], 4567)

    def test_ensure_strict_target_rejects_busy_port(self):
        cfg = self._cfg()
        t = {"id": "t2", "target_port": 1232, "ipv6_source": "item", "ipv6_item_id": "x"}
        with mock.patch.object(stun, "_ipv6_target_port_available", return_value=(False, "端口被占用")):
            with self.assertRaises(RuntimeError):
                stun._ensure_tunnel_ipv6_port(t, cfg, "240e:318::2", strict_target=True)
        self.assertNotIn("ipv6_ext_port", t)

    def test_existing_valid_port_is_preserved(self):
        cfg = self._cfg()
        t = {"id": "t2", "target_port": 4567, "ipv6_source": "item", "ipv6_ext_port": 60123}
        p = stun._ensure_tunnel_ipv6_port(t, cfg, "240e:318::2", strict_target=True)
        self.assertEqual(p, 60123)

    def test_target_port_conflict_checks(self):
        cfg = self._cfg()
        cfg["tunnels"][0]["ipv6_ext_port"] = 5666
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318::1"), \
             mock.patch.object(stun, "_port_free_on_ipv6", return_value=True):
            ok, msg = stun._ipv6_target_port_available(cfg, "240e:318::1", 5666)
            self.assertFalse(ok)
            self.assertIn("已被公网穿透规则", msg)
            ok2, _ = stun._ipv6_target_port_available(cfg, "240e:318::1", 4567)
            self.assertTrue(ok2)
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318::9"), \
             mock.patch.object(stun, "_port_free_on_ipv6", return_value=False):
            ok3, msg3 = stun._ipv6_target_port_available(cfg, "240e:318::9", 4567)
            self.assertFalse(ok3)
            self.assertIn("已被本机其它服务占用", msg3)


class TestMigrateExistingIpv6Ports(unittest.TestCase):
    def test_conflict_plus_one_and_skip_used(self):
        cfg = {
            "settings": {},
            "ipv6_forwards": [],
            "tunnels": [
                {"id": "a", "remark": "IPTV-1", "domain": "iptv.bxwjn.cn", "target_port": 1232,
                 "ipv6_source": "item", "ipv6_item_id": "A", "ipv6_ext_port": 55759, "enabled": True},
                {"id": "b", "remark": "IPTV-2", "domain": "iptv.bxwjn.cn", "target_port": 1234,
                 "ipv6_source": "item", "ipv6_item_id": "A", "ipv6_ext_port": 56794, "enabled": True},
                {"id": "c", "remark": "IPTV-3", "domain": "iptv.bxwjn.cn", "target_port": 1233,
                 "ipv6_source": "item", "ipv6_item_id": "A", "ipv6_ext_port": 55654, "enabled": True},
                {"id": "d", "remark": "NET", "domain": "net.bxwjn.cn", "target_port": 1235,
                 "ipv6_source": "item", "ipv6_item_id": "C", "ipv6_ext_port": 64762, "enabled": True},
            ],
        }
        blocked = {("240e::A", 1232), ("240e::A", 1234), ("240e::C", 1235)}

        def fake_resolve(t):
            return "240e::A" if t.get("ipv6_item_id") == "A" else "240e::C"

        def fake_free(ip6, port):
            return (ip6, port) not in blocked

        with mock.patch.object(stun, "_resolve_tunnel_ipv6", side_effect=fake_resolve), \
             mock.patch.object(stun, "_local_nginx_ipv6_reserved_hit", return_value=False), \
             mock.patch.object(stun, "_port_free_on_ipv6", side_effect=fake_free):
            changes = stun._migrate_existing_ipv6_ports(cfg)
        ports = {t["id"]: t["ipv6_ext_port"] for t in cfg["tunnels"]}
        self.assertEqual(ports["c"], 1233)   # 无冲突直接用内网端口
        self.assertEqual(ports["a"], 1235)   # 1232 冲突，1233 被占，1234 仍冲突，顺延到 1235
        self.assertEqual(ports["b"], 1236)   # 1234 冲突，顺延到 1236
        self.assertEqual(ports["d"], 1236)   # 1235 冲突 +1，不同 IPv6 地址可与其它规则同端口
        self.assertEqual(len(changes), 4)

    def test_existing_fixed_port_kept_and_own_old_port_ignored(self):
        cfg = {
            "settings": {},
            "ipv6_forwards": [],
            "tunnels": [
                {"id": "e", "remark": "clash", "domain": "clash.bxwjn.cn", "target_port": 9090,
                 "ipv6_source": "item", "ipv6_item_id": "E", "ipv6_ext_port": 9091, "enabled": True},
            ],
        }
        # 9090 被占用；9091 正在被本规则原有 nginx 监听，也应视为可用
        def fake_free(ip6, port):
            return port not in (9090, 9091)

        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e::E"), \
             mock.patch.object(stun, "_local_nginx_ipv6_reserved_hit", return_value=False), \
             mock.patch.object(stun, "_port_free_on_ipv6", side_effect=fake_free):
            changes = stun._migrate_existing_ipv6_ports(cfg)
        self.assertEqual(cfg["tunnels"][0]["ipv6_ext_port"], 9091)
        self.assertEqual(changes, [])


class TestIpv6FixedForward(unittest.TestCase):
    def _cfg(self, forwards=None):
        return {
            "cloudflare": {"zone_name": "bxwjn.cn"},
            "tunnels": [
                {
                    "id": "t1",
                    "remark": "NAS",
                    "domain": "nas.bxwjn.cn",
                    "target_host": "192.168.1.2",
                    "target_port": 5666,
                    "https": True,
                    "enabled": True,
                    "ipv6_source": "item",
                    "ipv6_item_id": "04ea3690",
                    "ipv6_ext_port": 60326,
                },
            ],
            "ipv6_forwards": forwards or [],
        }

    def test_entry_domain_maps_to_ipv6_relay(self):
        cfg = self._cfg()
        t, host, err = stun._find_ipv6_forward_rule(cfg, "nas.bxwjn.cn")
        self.assertEqual(err, "")
        self.assertEqual(t["id"], "t1")
        self.assertEqual(host, "nasipv6.bxwjn.cn")
        t2, host2, err2 = stun._find_ipv6_forward_rule(cfg, "nasipv6.bxwjn.cn")
        self.assertEqual(err2, "")
        self.assertEqual(t2["id"], "t1")
        self.assertEqual(host2, "nasipv6.bxwjn.cn")
        _, _, err3 = stun._find_ipv6_forward_rule(cfg, "unknown.bxwjn.cn")
        self.assertIn("没有对应", err3)

    def test_validate_fixed_port_and_conflicts(self):
        cfg = self._cfg()
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318:5f8e:3100:7f31:207d:5244:4274"), \
             mock.patch.object(stun, "_port_free_on_ipv6", return_value=True) as free:
            ok, msg, fields = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 4567, "192.168.1.2", 4567, None
            )
            self.assertTrue(ok, msg)
            self.assertEqual(fields["entry_port"], 4567)
            self.assertEqual(fields["_entry_host"], "nasipv6.bxwjn.cn")
            self.assertEqual(fields["_ipv6"], "240e:318:5f8e:3100:7f31:207d:5244:4274")
            free.assert_called_with("240e:318:5f8e:3100:7f31:207d:5244:4274", 4567)

            ok2, msg2, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 0, "192.168.1.2", 4567, None
            )
            self.assertFalse(ok2)
            self.assertIn("1-65535", msg2)

            ok3, msg3, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 4567, "192.168.1.2", 4567, None
            )
            self.assertTrue(ok3, msg3)

        # 端口被本机其它服务占用
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318:5f8e:3100:7f31:207d:5244:4274"), \
             mock.patch.object(stun, "_port_free_on_ipv6", return_value=False):
            ok4, msg4, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 4567, "192.168.1.2", 4567, None
            )
            self.assertFalse(ok4)
            self.assertIn("已被本机其它服务占用", msg4)

    def test_conflict_with_existing_forward_and_tunnel(self):
        cfg = self._cfg(forwards=[{
            "id": "f1", "entry_domain": "nas.bxwjn.cn", "entry_port": 4567,
            "target_host": "192.168.1.2", "target_port": 4567, "enabled": True,
        }])
        with mock.patch.object(stun, "_resolve_tunnel_ipv6", return_value="240e:318:5f8e:3100:7f31:207d:5244:4274"), \
             mock.patch.object(stun, "_port_free_on_ipv6", return_value=True):
            ok, msg, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 4567, "192.168.1.2", 4567, None
            )
            self.assertFalse(ok)
            self.assertIn("占用", msg)
            # 编辑自身同端口允许
            ok2, msg2, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 4567, "192.168.1.2", 4567, "f1"
            )
            self.assertTrue(ok2, msg2)
            # 与打洞规则 IPv6 外网端口冲突
            ok3, msg3, _ = stun._validate_ipv6_forward(
                cfg, "nas.bxwjn.cn", 60326, "192.168.1.2", 4567, "f1"
            )
            self.assertFalse(ok3)
            self.assertIn("公网穿透规则", msg3)

    def test_nginx_config_https_and_http_redirect(self):
        cfg = self._cfg()
        f = {
            "id": "f1", "remark": "网盘", "entry_domain": "nas.bxwjn.cn",
            "entry_port": 4567, "target_host": "192.168.1.2", "target_port": 4567,
            "enabled": True,
        }
        content = stun._nginx_https_config(
            cfg, [], [],
            [(f, "240e:318:5f8e:3100:7f31:207d:5244:4274", "nasipv6.bxwjn.cn")],
        )
        self.assertIn("listen [240e:318:5f8e:3100:7f31:207d:5244:4274]:4567 ssl;", content)
        self.assertIn("server_name nasipv6.bxwjn.cn;", content)
        self.assertIn("error_page 497 =301 https://$host:$server_port$request_uri;", content)
        self.assertIn("proxy_pass http://192.168.1.2:4567;", content)

    def test_required_cert_domains_include_forward_entry_host(self):
        cfg = self._cfg(forwards=[{
            "id": "f1", "entry_domain": "nas.bxwjn.cn", "entry_port": 4567,
            "target_host": "192.168.1.2", "target_port": 4567, "enabled": True,
        }])
        domains = stun._required_cert_domains(cfg)
        self.assertIn("nasipv6.bxwjn.cn", domains)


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


class TestChooseStun(unittest.TestCase):
    def setUp(self):
        stun._stun_cache["key"] = ""
        stun._stun_cache["ts"] = 0

    def test_picks_first_tcp_responsive_server(self):
        cfg = {
            "settings": {
                "stun_host": "bad.example.com",
                "stun_port": 3478,
                "stun_fallbacks": [
                    {"host": "good-cn.example.com", "port": 3478},
                    {"host": "other.example.com", "port": 3478},
                ],
            }
        }
        dns = {
            "bad.example.com": ["1.1.1.1"],
            "good-cn.example.com": ["2.2.2.2"],
            "other.example.com": ["3.3.3.3"],
        }
        probed = []

        def fake_probe(ip, port, timeout=1.5):
            probed.append(ip)
            return 25.0 if ip == "2.2.2.2" else None

        with mock.patch.object(stun, "_resolve_a_dns", side_effect=lambda h: dns.get(h, [])), \
             mock.patch.object(stun, "_tcp_stun_probe", side_effect=fake_probe):
            val = stun._choose_stun(cfg)
        self.assertEqual(val, ("2.2.2.2", 3478, "good-cn.example.com"))
        # 坏服务器探测失败后继续找下一个, 找到即停止, 不再探测后面的服务器
        self.assertEqual(probed, ["1.1.1.1", "2.2.2.2"])

    def test_tcp_probe_ignores_udp_only_server(self):
        cfg = {"settings": {"stun_host": "udp-only.example.com", "stun_port": 3478,
                            "stun_fallbacks": [{"host": "tcp-ok.example.com", "port": 3478}]}}
        dns = {"udp-only.example.com": ["1.1.1.1"], "tcp-ok.example.com": ["2.2.2.2"]}

        def fake_probe(ip, port, timeout=1.5):
            return 30.0 if ip == "2.2.2.2" else None

        with mock.patch.object(stun, "_resolve_a_dns", side_effect=lambda h: dns.get(h, [])), \
             mock.patch.object(stun, "_tcp_stun_probe", side_effect=fake_probe):
            val = stun._choose_stun(cfg)
        self.assertEqual(val, ("2.2.2.2", 3478, "tcp-ok.example.com"))

    def test_fallback_to_first_resolved_when_none_responsive(self):
        cfg = {"settings": {"stun_host": "a.example.com", "stun_port": 3478, "stun_fallbacks": []}}
        with mock.patch.object(stun, "_resolve_a_dns", return_value=["1.2.3.4"]), \
             mock.patch.object(stun, "_tcp_stun_probe", return_value=None):
            val = stun._choose_stun(cfg)
        self.assertEqual(val, ("1.2.3.4", 3478, "a.example.com"))


class TestIpv6ForwardIdempotency(unittest.TestCase):
    def _cfg(self):
        return {
            "cloudflare": {"zone_name": "example.com"},
            "tunnels": [{
                "id": "t1", "remark": "NAS", "domain": "nas.example.com",
                "target_host": "192.168.1.2", "target_port": 5666, "https": True,
                "enabled": True, "ipv6_source": "item", "ipv6_item_id": "x1",
                "ipv6_ext_port": 5666,
            }],
            "ipv6_forwards": [{
                "id": "f1", "remark": "T3Fap", "enabled": True, "created_at": 1,
                "entry_domain": "nas.example.com", "entry_port": 8521,
                "target_host": "192.168.1.2", "target_port": 8521,
            }],
        }

    def test_find_identical_forward(self):
        cfg = self._cfg()
        hit = stun._find_identical_ipv6_forward(
            cfg, "T3Fap", "NAS.example.com", 8521, "192.168.1.2", 8521, True
        )
        self.assertIsNotNone(hit)
        self.assertEqual(hit["id"], "f1")
        # 任一项不同都不算同一提交
        self.assertIsNone(stun._find_identical_ipv6_forward(
            cfg, "T3Fap", "nas.example.com", 8522, "192.168.1.2", 8521, True))
        self.assertIsNone(stun._find_identical_ipv6_forward(
            cfg, "T3Fap", "nas.example.com", 8521, "192.168.1.2", 8521, False))
        self.assertIsNone(stun._find_identical_ipv6_forward(
            cfg, "other", "nas.example.com", 8521, "192.168.1.2", 8521, True))

    def test_add_duplicate_returns_success_without_validation(self):
        cfg = self._cfg()
        body = stun.Ipv6ForwardIn(
            remark="T3Fap", entry_domain="nas.example.com", entry_port=8521,
            target_host="192.168.1.2", target_port=8521, enabled=True,
        )
        saved = []
        with mock.patch.object(stun, "_load_cfg", return_value=cfg), \
             mock.patch.object(stun, "_save_cfg", side_effect=lambda c: saved.append(c)), \
             mock.patch.object(stun, "_validate_ipv6_forward", side_effect=AssertionError("不应重复校验")), \
             mock.patch.object(stun, "_public_ipv6_forward", return_value={"id": "f1"}):
            res = stun.stun_add_ipv6_forward(body)
        self.assertTrue(res["success"])
        self.assertEqual(saved, [])
        self.assertEqual(len(cfg["ipv6_forwards"]), 1)

    def test_delete_missing_forward_is_idempotent_success(self):
        cfg = self._cfg()
        cfg["ipv6_forwards"] = []
        with mock.patch.object(stun, "_load_cfg", return_value=cfg), \
             mock.patch.object(stun, "_save_cfg") as m_save, \
             mock.patch.object(stun, "_apply_ipv6_forward_changes") as m_apply:
            res = stun.stun_delete_ipv6_forward("f-missing")
        self.assertTrue(res["success"])
        self.assertEqual(res["message"], "已删除")
        m_save.assert_not_called()
        m_apply.assert_not_called()

    def test_toggle_same_state_is_idempotent_success(self):
        cfg = self._cfg()
        with mock.patch.object(stun, "_load_cfg", return_value=cfg), \
             mock.patch.object(stun, "_save_cfg") as m_save, \
             mock.patch.object(stun, "_apply_ipv6_forward_changes") as m_apply, \
             mock.patch.object(stun, "_public_ipv6_forward", return_value={"id": "f1"}):
            res = stun.stun_toggle_ipv6_forward(
                "f1", stun.Ipv6ForwardToggleIn(enabled=True)
            )
        self.assertTrue(res["success"])
        self.assertEqual(res["message"], "已启用")
        m_save.assert_not_called()
        m_apply.assert_not_called()

    def test_apply_defers_firewall_reload_to_background_thread(self):
        cfg = self._cfg()
        with mock.patch.object(stun, "_load_cfg", return_value=cfg), \
             mock.patch.object(stun, "_sync_v6_firewall", return_value=True) as m_fw, \
             mock.patch.object(stun, "_reload_firewall_async") as m_reload, \
             mock.patch.object(stun, "_sync_https_proxy", return_value=(True, "")):
            ok, err = stun._apply_ipv6_forward_changes()
        self.assertTrue(ok)
        self.assertEqual(err, "")
        m_fw.assert_called_once_with(cfg, reload=False)
        m_reload.assert_called_once_with()
        with mock.patch.object(stun, "_load_cfg", return_value=cfg), \
             mock.patch.object(stun, "_sync_v6_firewall", return_value=False), \
             mock.patch.object(stun, "_reload_firewall_async") as m_reload2, \
             mock.patch.object(stun, "_sync_https_proxy", return_value=(True, "")):
            stun._apply_ipv6_forward_changes()
        m_reload2.assert_not_called()


class TestHealthBatchGuardAndFirewallReload(unittest.TestCase):
    def setUp(self):
        self._old_rt = stun._rt
        self._old_pending = stun._fw_reload_pending
        self._old_active = stun._start_tunnel_active
        stun._fw_reload_pending = False
        stun._start_tunnel_active = False

    def tearDown(self):
        stun._rt = self._old_rt
        stun._fw_reload_pending = self._old_pending
        stun._start_tunnel_active = self._old_active

    def test_read_listen_ports_v4(self):
        data = (
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 00000000:04D3 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1\n"
            "   1: 0100007F:3019 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2\n"
            "   2: 00000000:1F90 0100007F:3019 01 00000000:00000000 00:00000000 00000000     0        0 3\n"
        )
        with mock.patch("builtins.open", mock.mock_open(read_data=data)):
            ports = stun._read_listen_ports_v4()
        self.assertEqual(ports, {0x04D3, 0x3019})
        with mock.patch("builtins.open", side_effect=OSError("boom")):
            self.assertIsNone(stun._read_listen_ports_v4())

    def test_batch_recheck_guards_and_filters(self):
        cfg = {"settings": {"wan_iface": "pppoe-PPPOE"}}
        t1 = {"id": "t1", "bind_port": 8080, "remark": "A"}
        t2 = {"id": "t2", "bind_port": 9090, "remark": "B"}
        failed = [(t1, {"bind_port": 8080}), (t2, {"bind_port": 9090})]

        with mock.patch.object(stun, "_wan_iface", return_value="pppoe-PPPOE"), \
             mock.patch.object(stun, "_wan_ipv4", return_value=""):
            self.assertEqual(stun._recheck_batch_natmap_failed(cfg, failed),
                             (False, [], "WAN IPv4 未就绪"))

        with mock.patch.object(stun, "_wan_iface", return_value="pppoe-PPPOE"), \
             mock.patch.object(stun, "_wan_ipv4", return_value="10.0.0.2"), \
             mock.patch.object(stun, "_read_listen_ports_v4", return_value=None):
            self.assertEqual(stun._recheck_batch_natmap_failed(cfg, failed),
                             (False, [], "本机监听表读取异常"))

        # 复核时端口都在监听 -> 判定为瞬时误判, 不重启
        with mock.patch.object(stun, "_wan_iface", return_value="pppoe-PPPOE"), \
             mock.patch.object(stun, "_wan_ipv4", return_value="10.0.0.2"), \
             mock.patch.object(stun, "_read_listen_ports_v4", side_effect=[{8080, 9090}, {8080, 9090}]), \
             mock.patch.object(stun.time, "sleep", return_value=None):
            self.assertEqual(stun._recheck_batch_natmap_failed(cfg, failed),
                             (False, [], "本地端口已恢复"))

        # 复核后只有 t2 仍未监听 -> 仅处理 t2
        with mock.patch.object(stun, "_wan_iface", return_value="pppoe-PPPOE"), \
             mock.patch.object(stun, "_wan_ipv4", return_value="10.0.0.2"), \
             mock.patch.object(stun, "_read_listen_ports_v4", side_effect=[{8080}, {8080}]), \
             mock.patch.object(stun.time, "sleep", return_value=None):
            ok, still, reason = stun._recheck_batch_natmap_failed(cfg, failed)
        self.assertTrue(ok)
        self.assertEqual([t["id"] for t, _r in still], ["t2"])
        self.assertEqual(reason, "")

    def test_firewall_open_defers_reload(self):
        with mock.patch.object(stun.firewall_auto, "auto_open_port", return_value=True) as m_open, \
             mock.patch.object(stun, "_reload_firewall", return_value=False) as m_reload:
            self.assertTrue(stun._firewall_open(54321))
        m_open.assert_called_once_with(54321, "tcp", prefix=stun.STUN_FW_PREFIX)
        m_reload.assert_called_once_with(force=False)

    def test_sync_v6_firewall_no_reload_sets_pending(self):
        cfg = {"tunnels": [{"id": "t1", "enabled": True, "ipv6_source": "item", "ipv6_ext_port": 6000}]}
        with mock.patch.object(stun.firewall_auto, "_list_rules", return_value=[]), \
             mock.patch.object(stun.firewall_auto, "auto_open_port", return_value=True), \
             mock.patch.object(stun, "_reload_firewall") as m_reload:
            changed = stun._sync_v6_firewall(cfg, reload=False)
        self.assertTrue(changed)
        self.assertTrue(stun._fw_reload_pending)
        m_reload.assert_not_called()

    def test_waiting_start_counts_as_queue_busy(self):
        stun._rt = {"t1": {"status": "等待启动"}}
        self.assertTrue(stun._tunnel_queue_busy())
        self.assertTrue(stun._fw_reload_blocked())
        stun._rt = {"t1": {"status": "运行中"}}
        self.assertFalse(stun._tunnel_queue_busy())
        self.assertFalse(stun._fw_reload_blocked())

    def test_deferred_reload_waits_for_whole_batch_and_runs_once(self):
        stun._rt = {
            "t1": {"status": "打孔中"},
            "t2": {"status": "等待启动"},
            "t3": {"status": "等待启动"},
        }
        stun._fw_reload_pending = False
        with mock.patch.object(stun, "_run", return_value=(True, "")) as m_run:
            self.assertFalse(stun._reload_firewall(force=False))
            self.assertTrue(stun._fw_reload_pending)
            self.assertFalse(stun._flush_deferred_firewall_reload())
            self.assertEqual(m_run.call_count, 0)
            stun._rt = {k: {"status": "运行中"} for k in ("t1", "t2", "t3")}
            self.assertTrue(stun._flush_deferred_firewall_reload())
            self.assertFalse(stun._fw_reload_pending)
        m_run.assert_called_once_with(["/etc/init.d/firewall", "reload"], timeout=15)

    def test_handle_health_failures_marks_all_in_batch(self):
        stun._rt = {
            "t1": {"status": "运行中", "pid": 111, "bind_port": 41001},
            "t2": {"status": "运行中", "pid": 222, "bind_port": 41002},
            "t3": {"status": "运行中", "pid": 333, "bind_port": 41003},
        }
        tunnels = [
            {"id": "t1", "remark": "A", "enabled": True, "bind_port": 41001},
            {"id": "t2", "remark": "B", "enabled": True, "bind_port": 41002},
            {"id": "t3", "remark": "C", "enabled": True, "bind_port": 41003},
        ]
        calls = []

        def fake_restart(tunnel, rt, natmap_bad, now=None, batch=False):
            calls.append((tunnel["id"], batch))
            rt.update(status="等待启动", pid=0)
            return True

        with mock.patch.object(stun, "_restart_unhealthy_tunnel_if_needed", side_effect=fake_restart), \
             mock.patch.object(stun, "_log") as m_log:
            n = stun._handle_health_failures(
                [(t, stun._rt[t["id"]]) for t in tunnels], 1000
            )
        self.assertEqual(n, 3)
        self.assertEqual(calls, [("t1", True), ("t2", True), ("t3", True)])
        self.assertTrue(all(stun._rt[t["id"]]["status"] == "等待启动" for t in tunnels))
        self.assertTrue(any("批量自愈" in str(c.args[0]) for c in m_log.call_args_list))

    def test_handle_health_failures_single_uses_non_batch(self):
        stun._rt = {"t1": {"status": "运行中", "pid": 111, "bind_port": 41001}}
        t1 = {"id": "t1", "remark": "A", "enabled": True, "bind_port": 41001}
        calls = []

        def fake_restart(tunnel, rt, natmap_bad, now=None, batch=False):
            calls.append((tunnel["id"], batch))
            return True

        with mock.patch.object(stun, "_restart_unhealthy_tunnel_if_needed", side_effect=fake_restart), \
             mock.patch.object(stun, "_log"):
            n = stun._handle_health_failures([(t1, stun._rt["t1"])], 1000)
        self.assertEqual(n, 1)
        self.assertEqual(calls, [("t1", False)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
