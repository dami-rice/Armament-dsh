# -*- coding: utf-8 -*-
"""recorder 两项回归：tcp_hosts 固定 ^$ 且不可被 extra_args 覆盖；Windows 中文路径 CA 镜像。"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _sandbox as sb_mod  # noqa: E402


class RecorderCaCompatTests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox(prefix="apf-ca-compat-")
        self.addCleanup(self.sb.close)

    @unittest.skipUnless(sys.platform == "win32", "仅 Windows 需要 ASCII CA 镜像")
    def test_ascii_ca_mirror_copies_unicode_path_and_refreshes_content(self):
        from capture import recorder
        src_dir = self.sb.root / "中文目录"
        src_dir.mkdir(parents=True, exist_ok=True)
        src = src_dir / "mitmproxy-ca-cert.pem"
        src.write_bytes(b"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n")
        pd = self.sb.root / "ProgramDataAscii"
        pd.mkdir()
        with mock.patch.dict(os.environ, {"PROGRAMDATA": str(pd), "PUBLIC": str(self.sb.root / "PublicAscii")},
                             clear=False):
            dst = recorder._ascii_ca_mirror(src)
            self.assertTrue(str(dst).isascii(), f"兼容 CA 路径必须全 ASCII：{dst}")
            self.assertNotEqual(Path(dst), src)
            self.assertTrue(Path(dst).is_file())
            self.assertEqual(Path(dst).read_bytes(), src.read_bytes())
            self.assertTrue(str(Path(dst)).startswith(str(pd)), f"应优先写入 PROGRAMDATA：{dst}")

            # 同一源路径内容更新后镜像需同步刷新
            src.write_bytes(b"-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n")
            dst2 = recorder._ascii_ca_mirror(src)
            self.assertEqual(dst, dst2)
            self.assertEqual(Path(dst).read_bytes(), src.read_bytes())

            # 源路径已是 ASCII 时原样返回，不创建镜像
            plain = self.sb.root / "plain-ca.pem"
            plain.write_bytes(b"plain")
            self.assertEqual(recorder._ascii_ca_mirror(plain), str(plain))

    def test_recorder_start_pins_tcp_hosts_and_filters_overrides(self):
        from capture import recorder

        target = self.sb.target("proj-tcphosts")
        sb_mod.write_project(target, host="127.0.0.1", port=19873)
        captured = {}
        with mock.patch.dict(os.environ, {
            "HOME": str(self.sb.home), "USERPROFILE": str(self.sb.home),
            "APF_CONFIG_DIR": str(self.sb.home / ".apf"),
            "APF_TARGET": str(target),
        }, clear=True), \
                mock.patch.object(recorder, "status", return_value={"running": False}), \
                mock.patch.object(recorder, "_wait_port", return_value=True), \
                mock.patch.object(recorder, "_mitmdump", return_value="mitmdump-fake"), \
                mock.patch("subprocess.Popen") as mp:
            fake_proc = mock.Mock()
            fake_proc.pid = 99999999
            fake_proc.poll.return_value = None
            mp.return_value = fake_proc
            state = recorder.start(
                str(target), host="127.0.0.1", port=19873,
                allow_hosts=["127.0.0.1"],
                extra_args=["--set=tcp_hosts=.*", "tcp_hosts=.*", "--rawtcp", "--foo-keep"])
            captured["cmd"] = mp.call_args[0][0]

        cmd = [str(x) for x in captured["cmd"]]
        self.assertIn("tcp_hosts=^$", cmd)
        self.assertNotIn("tcp_hosts=", cmd)
        joined = " ".join(cmd)
        self.assertNotIn("tcp_hosts=.*", joined, "extra_args 不得覆盖 tcp_hosts")
        self.assertNotIn("--rawtcp", cmd)
        self.assertIn("--foo-keep", cmd, "无关 extra_args 仍应保留")
        self.assertEqual(state.get("ca_cert_compat"), state.get("ca_cert"),
                         "mock 环境 CA 不存在时 compat 回退原路径")


if __name__ == "__main__":
    unittest.main()