"""Регрессии пяти правок WARP: самопроверка TikTok, ключ звена, выключение
Gemini, покрытие Gemini в режиме своего адреса и уборка осиротевших звеньев
YouTube/игры. Все внешние команды подменены; боевые файлы и правила не трогаются."""
import json
import os
import contextlib
import tempfile
import time
import unittest

from _support import panel_module, read

panel = panel_module()


class Swap:
    def __init__(self, obj, name, value):
        self.obj, self.name, self.value = obj, name, value
        self.old = getattr(obj, name, None)

    def __enter__(self):
        setattr(self.obj, self.name, self.value)
        return self

    def __exit__(self, *a):
        setattr(self.obj, self.name, self.old)


def tmp_state(test, name, content=None):
    d = tempfile.mkdtemp(prefix="veil-warp-fix-")
    test.addCleanup(lambda: __import__("shutil").rmtree(d, ignore_errors=True))
    path = os.path.join(d, name)
    if content is not None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(content, fh)
    return path


def read_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class TikTokSelftest(unittest.TestCase):
    def test_view_separates_tiktok_word_from_the_link_word(self):
        st = tmp_state(self, "state.json")
        with Swap(panel, "_TW_STATE", st), \
                Swap(panel, "_tw_want", lambda: True), \
                Swap(panel, "_tw_tiktok_on", lambda: False), \
                Swap(panel, "_tw_hub_on", lambda: True), \
                Swap(panel, "_tw_registered", lambda reg=None: None), \
                Swap(panel, "_tw_link_ready", lambda *a, **k: False), \
                Swap(panel, "_tw_cmd", lambda *a, **k: (1, "", "")), \
                Swap(panel, "_tw_bypass_present", lambda *a, **k: False), \
                Swap(panel, "_tv_doc", lambda: {}), \
                Swap(panel, "PRIV", None):
            v = panel._tw_view()
        self.assertTrue(v["want"], "хаб/список просят звено")
        self.assertFalse(v["tiktok_want"], "но покрытие TikTok выключено")

    def test_selftest_judges_tiktok_by_its_own_word(self):
        py = read("panel.py")
        leg = py[py.find("tv = _tw_view()", py.find("#338")):]
        leg = leg[:leg.find("# #493")]
        self.assertIn('if not tv.get("tiktok_want"):', leg)
        self.assertNotIn('if not tv.get("want"):', leg)


class TikTokLinkKey(unittest.TestCase):
    def test_pubkey_reads_private_key_through_stdin(self):
        calls = []

        def cmd(*a, **kw):
            calls.append((a, kw))
            if a == ("wg", "pubkey"):
                return 0, "NEWPUB", ""
            return 1, "", "unexpected"

        with Swap(panel, "_tw_cmd", cmd):
            self.assertEqual(panel._tw_pubkey("PRIV"), "NEWPUB")
        self.assertEqual(calls[0][0], ("wg", "pubkey"))
        self.assertEqual(calls[0][1].get("input"), "PRIV\n")

    def test_ready_refuses_interface_with_old_account_key(self):
        class Routes(dict):
            def get(self, key, default=None):
                return "tkw0"

        state = {"pub": "OLD"}

        def cmd(*a, **kw):
            if a == ("ip", "-o", "link", "show", "tkw0"):
                return 0, "5: tkw0: <BROADCAST,NOARP,UP,LOWER_UP>", ""
            if a == ("wg", "show", "tkw0", "public-key"):
                return 0, state["pub"], ""
            if a == ("wg", "pubkey"):
                return 0, "NEW", ""
            if a == ("wg", "show", "tkw0", "endpoints"):
                return 0, "cloud:2408", ""
            return 1, "", "unexpected %r" % (a,)

        reg = {"private_key": "PRIV"}
        nets = ["198.51.100.0/24"]
        with Swap(panel, "_tw_cmd", cmd), Swap(panel, "_tw_routes",
                                                lambda tbl=None: Routes()):
            self.assertFalse(panel._tw_link_ready(nets, reg=reg),
                             "старый ключ на интерфейсе — связь не готова")
            state["pub"] = "NEW"
            self.assertTrue(panel._tw_link_ready(nets, reg=reg),
                            "ключ совпал с аккаунтом — связь готова")

    def test_tick_rebuilds_link_cleanly_when_account_changed(self):
        reg = {"private_key": "PRIV", "peer_public_key": "PEER",
               "tunnel_v4": "172.16.0.2", "endpoint": "cloud", "endpoint_port": "2408"}
        st = tmp_state(self, "tw-state.json", {"probe_ip": panel._TW_PROBE_IP})
        seen = tmp_state(self, "tw-seen.json", {"ips": [], "set": "", "at": 0})
        calls = []

        class Routes(dict):
            def get(self, key, default=None):
                return "tkw0"

        def cmd(*a, **kw):
            if a == ("ip", "link", "show", "tkw0"):
                return 0, "5: tkw0: UP", ""
            if a == ("ip", "-o", "link", "show", "tkw0"):
                return 0, "5: tkw0: <BROADCAST,NOARP,UP,LOWER_UP>", ""
            if a == ("wg", "show", "tkw0", "public-key"):
                return 0, "OLD", ""
            if a == ("wg", "pubkey"):
                return 0, "NEW", ""
            if a == ("wg", "show", "tkw0", "endpoints"):
                return 0, "cloud:2408", ""
            if a == ("ip", "-o", "rule", "show"):
                return 0, "", ""
            if a[:2] == ("ip", "link") and a[2:3] == ("del",):
                calls.append(("del", a))
                return 0, "", ""
            if a[:3] == ("ip", "rule", "add"):
                calls.append(("rule", a))
                return 0, "", ""
            calls.append(("other", a))
            return 0, "", ""

        def link_up(reg_, nets, full=False):
            calls.append(("link_up", full))
            return ""

        with contextlib.ExitStack() as stack:
            for name, value in (
                    ("SBX", False),
                    ("CFG_CACHE", {"tiktok_warp": True}),
                    ("_TW_STATE", st),
                    ("_TW_SEEN", seen),
                    ("_TW_RES_AT", time.time()),
                    ("_TW_REG", st + ".reg"),
                    ("_TW_ERR", ""),
                    ("_tw_want", lambda: True),
                    ("_tw_tiktok_on", lambda: True),
                    ("_tw_hub_on", lambda: False),
                    ("_tw_migrate_once", lambda: None),
                    ("_tw_registered", lambda reg=None, _r=reg: _r),
                    ("_wm_cfg", lambda key="warp_manual": ([], [])),
                    ("_wm_exact", lambda ips: ()),
                    ("_tw_cmd", cmd),
                    ("_tw_routes", lambda tbl=None: Routes()),
                    ("_tw_handshake_age", lambda dev=None: 5),
                    ("_tw_link_up", link_up),
                    ("_tw_sync", lambda *a, **k: ""),
                    ("_tw_probe", lambda *a, **k: None),
                    ("_tv_after", lambda: None),
                    ("_tw_ring_cfg", lambda: ""),
                    ("_tw_bypass_on", lambda *a, **k: "")):
                stack.enter_context(Swap(panel, name, value))
            panel._tw_tick()

        kinds = [c[0] for c in calls]
        self.assertIn("del", kinds, "старый интерфейс обязан быть снят перед пересборкой")
        self.assertIn("link_up", kinds, "звено обязано пересобраться под новый ключ")
        self.assertLess(kinds.index("del"), kinds.index("link_up"))
        self.assertNotIn("other", kinds, calls)
        saved = read_json(st)
        self.assertTrue(saved.get("up"))


class GeminiFixes(unittest.TestCase):
    def test_disable_persists_mode_off_and_clears_source_fields(self):
        st_path = tmp_state(self, "gd-state.json", {
            "enabled": True, "mode": "src", "src": "192.0.2.10",
            "src_cc": "NL", "src_at": 123, "src_note": "note", "error": "old"})
        reapply = []

        with Swap(panel, "SBX", False), \
                Swap(panel, "CFG_CACHE", {"gemini_direct": False}), \
                Swap(panel, "_GD_STATE", st_path), \
                Swap(panel, "_GD_ERR", ""), \
                Swap(panel, "_tw_cmd", lambda *a, **k: (0, "", "")), \
                Swap(panel, "_gd_rules", lambda fam=4: []), \
                Swap(panel, "_gd_src_rules", lambda: []), \
                Swap(panel, "_gs_tick", lambda nets, pool: ("off", None)), \
                Swap(panel, "_gd_reapply",
                     lambda s, d, a: reapply.append((s, d, a)) or ""), \
                Swap(panel, "_gd_applied", lambda force=False: {}):
            panel._gd_tick()

        saved = read_json(st_path)
        self.assertFalse(saved.get("enabled"))
        self.assertEqual(saved.get("mode"), "off", "выключение обязано лечь на диск")
        for key in ("src", "src_cc", "src_at", "src_note"):
            self.assertIsNone(saved.get(key), key)
        self.assertEqual(saved.get("error"), "")
        self.assertEqual(len(reapply), 1)

    def test_probe_counts_covered_by_src_table_not_youtube_window(self):
        st_path = tmp_state(self, "gd-probe.json", {
            "enabled": True, "mode": "src", "src": "192.0.2.10",
            "src_cc": "NL"})
        pool = ["198.51.100.1", "198.51.100.2", "198.51.100.3"]

        def cmd(*a, **kw):
            if a[:3] == ("ip", "route", "get"):
                if "mark" in a:
                    return 0, "198.51.100.1 via 10.0.0.1 dev net0 table 208", ""
                return 0, "198.51.100.1 via 10.0.0.1 dev net0 table 204", ""
            return 0, "", ""

        app = {"read": True, "tag": True, "rule": True, "dev": "net0",
               "mark": panel._GD_BYPASS_MARK, "sig_drift": False, "error": ""}
        with Swap(panel, "CFG_CACHE", {"gemini_direct": True, "gemini_warp": False,
                                       "youtube_warp": False}), \
                Swap(panel, "_GD_STATE", st_path), \
                Swap(panel, "_GD_LINK", st_path + ".link"), \
                Swap(panel, "_GD_PROBE_AT", 0.0), \
                Swap(panel, "_tw_cmd", cmd), \
                Swap(panel, "_gd_ring_dev", lambda: ("net0", "")), \
                Swap(panel, "_gd_applied", lambda force=False: app), \
                Swap(panel, "_tw_rules", lambda tbl=None: []), \
                Swap(panel, "_gd_pool", lambda: list(pool)), \
                Swap(panel, "_gd_pool6", lambda: []), \
                Swap(panel, "_gd_page", lambda *a, **k: ("ok", "")), \
                Swap(panel, "_gd_rules", lambda fam=4: []), \
                Swap(panel, "_gd_src_rules", lambda: []), \
                Swap(panel, "_gs_rules", lambda: []), \
                Swap(panel, "_gs_registered", lambda: False), \
                Swap(panel, "_gd_kernel_clients", lambda: None):
            panel._gd_probe(force=True)

        saved = read_json(st_path)
        self.assertEqual(saved.get("pool"), 3)
        self.assertEqual(saved.get("covered"), 3,
                         "в режиме своего адреса накрытие судит таблица 208")
        self.assertEqual(saved.get("esc"), 0)
        self.assertEqual(saved.get("shared"), 3)
        self.assertEqual(saved.get("route_tbl"), "208")


class LinkDisableCleanup(unittest.TestCase):
    def run_tick(self, tick, iface, state_path, cfg_word, orphan):
        calls = []
        is_yw = iface == panel._YW_IF
        bypass_mark = panel._YW_BYPASS_MARK if is_yw else panel._GM_BYPASS_MARK

        def cmd(*a, **kw):
            if a == ("ip", "link", "show", iface):
                if orphan:
                    return 0, "5: %s: UP" % iface, ""
                return 1, "", "Device does not exist"
            if a == ("ip", "-o", "rule", "show"):
                return 0, ("700: from all to 203.0.113.0/24 lookup 205\n"
                           "690: from all fwmark 0x%x lookup main"
                           % bypass_mark if orphan else ""), ""
            if a[:3] == ("ip", "link", "del"):
                calls.append(("link-del", a))
                return 0, "", ""
            if a[:3] == ("ip", "rule", "del"):
                calls.append(("rule-del", a))
                return 0, "", ""
            calls.append(("other", a))
            return 0, "", ""

        cfg = dict(panel.CFG_CACHE)
        cfg[cfg_word] = False
        with Swap(panel, "SBX", False), Swap(panel, "CFG_CACHE", cfg), \
                Swap(panel, "_tw_cmd", cmd), \
                Swap(panel, "_YW_STATE" if is_yw else "_GM_STATE", state_path), \
                Swap(panel, "_YW_ERR" if is_yw else "_GM_ERR", ""):
            tick()
        return calls, read_json(state_path)

    def test_youtube_disable_removes_orphans_and_persists_clean_state(self):
        stale = {
            "enabled": False, "up": False, "count": 0, "nets": [], "error": "",
            "tunnel_v4": "10.0.0.2", "handshake_age": 7,
            "region_direct": "RU", "region_tunnel": "NL",
            "probe_ip": "203.0.113.1", "probe_at": 123, "probe_error": "timeout"}
        for orphan in (False, True):
            with self.subTest(orphan=orphan):
                path = tmp_state(self, "yw-state.json", dict(stale))
                calls, saved = self.run_tick(panel._yw_tick, panel._YW_IF, path,
                                             "youtube_warp", orphan)
                kinds = [c[0] for c in calls]
                if orphan:
                    self.assertIn("link-del", kinds)
                    self.assertIn("rule-del", kinds)
                else:
                    self.assertNotIn("link-del", kinds)
                self.assertFalse(saved.get("enabled"))
                self.assertFalse(saved.get("up"))
                self.assertEqual(saved.get("nets"), [])
                self.assertIsNone(saved.get("handshake_age"))
                self.assertEqual(saved.get("tunnel_v4"), "")
                for key in ("region_direct", "region_tunnel", "probe_ip",
                            "probe_at"):
                    self.assertIsNone(saved.get(key), key)
                self.assertEqual(saved.get("probe_error"), "")

    def test_game_disable_removes_orphans_and_persists_clean_state(self):
        stale = {
            "enabled": False, "up": False, "count": 0, "nets": [], "error": "",
            "tunnel_v4": "10.0.0.2", "handshake_age": 7,
            "feeds_direct": [{"feed": "geojs"}], "region_direct": "NL",
            "as_direct": "210644", "holder_direct": "X", "addr_direct": "203.0.113.1",
            "region_tunnel": "NL", "as_tunnel": "1", "holder_tunnel": "X",
            "addr_tunnel": "203.0.113.2", "probe_ip": "203.0.113.1",
            "feed_ip": "203.0.113.1", "probe_at": 123, "probe_error": "timeout",
            "loop": {"verdict": "держится", "total": 5}}
        for orphan in (False, True):
            with self.subTest(orphan=orphan):
                path = tmp_state(self, "gm-state.json", dict(stale))
                calls, saved = self.run_tick(panel._gm_tick, panel._GM_IF, path,
                                             "game_warp", orphan)
                kinds = [c[0] for c in calls]
                if orphan:
                    self.assertIn("link-del", kinds)
                    self.assertIn("rule-del", kinds)
                else:
                    self.assertNotIn("link-del", kinds)
                self.assertFalse(saved.get("enabled"))
                self.assertFalse(saved.get("up"))
                self.assertEqual(saved.get("nets"), [])
                self.assertIsNone(saved.get("handshake_age"))
                self.assertEqual(saved.get("tunnel_v4"), "")
                self.assertEqual(saved.get("feeds_direct"), [])
                self.assertEqual(saved.get("loop"), {})
                self.assertEqual(saved.get("probe_error"), "")
                for key in ("region_direct", "as_direct", "holder_direct",
                            "addr_direct", "region_tunnel", "as_tunnel",
                            "holder_tunnel", "addr_tunnel", "probe_ip",
                            "feed_ip", "probe_at"):
                    self.assertIsNone(saved.get(key), key)


if __name__ == "__main__":
    unittest.main()
