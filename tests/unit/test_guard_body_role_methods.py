# -*- coding: utf-8 -*-
"""任务卡 1-1（脚本矩阵与 role 透传）、1-2（方法白名单与 CONNECT 禁令收尾）、
1-4（body / multipart 文件名 / role 进 guard，2MB 上限 fail-closed）契约测试。

夹具只使用 tests/unit/_sandbox.py 的沙箱与 start_mitmdump_direct（绝不触碰系统代理、PAC 注册表、真实目标）。
"""
import http.client
import inspect
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
for p in (str(ROOT), str(HERE)):
    if p not in sys.path:
        sys.path.insert(0, p)

import _sandbox as sb_mod  # noqa: E402
import constraints  # noqa: E402
import scope_util  # noqa: E402
from capture import guard as capture_guard  # noqa: E402


def _write_constraints(target, deny=None, allow=None):
    data = {"schema": "constraints/v2", "allow": list(allow or []), "deny": list(deny or [])}
    (Path(target) / "constraints.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")


def _multipart(filename, content=b"payload", field="file"):
    boundary = "----ApfB1Boundary9f2c"
    raw = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode("utf-8") + content + f"\r\n--{boundary}--\r\n".encode("utf-8")
    return raw, f"multipart/form-data; boundary={boundary}"


class ScriptMatrixB1Tests(unittest.TestCase):
    """1-1 脚本矩阵：所有 import probe_gate / runtime_http 的脚本均纳入最小安全调用冒烟表。"""

    def test_01_script_matrix_smoke_and_probe_gate_coverage(self):
        scripts = sorted((ROOT / "skills").glob("*/scripts/*.py"))
        self.assertGreaterEqual(len(scripts), 10, "skills/*/scripts/*.py 数量异常，矩阵统计不可靠")

        # 构造每个脚本的“最小安全调用”（纯本地参数解析 / 本地文件解析，绝不向真实目标发包）。
        with sb_mod.Sandbox(prefix="apf-b1-matrix-") as sb:
            api_txt = sb.root / "api_static.txt"
            api_txt.write_text("/api/a\n/api/admin\n", encoding="utf-8")
            route_txt = sb.root / "routes.txt"
            route_txt.write_text("/api/a UserController\n", encoding="utf-8")
            perm_out = sb.root / "perm_out.json"
            route_out = sb.root / "route_out.json"

            cases = {}
            for sp in scripts:
                rel = sp.relative_to(ROOT).as_posix()
                if sp.name == "build_perm_tree.py":
                    cases[rel] = ([str(api_txt), str(perm_out)], 0)
                elif sp.name == "extract_route_map.py":
                    cases[rel] = ([str(route_txt), str(route_out)], 0)
                else:
                    cases[rel] = (["--help"], 0)
            cases["body.py"] = (["--help"], 0)
            cases["capture.py"] = (["--help"], 0)
            cases["scripts/preflight.py"] = (["--help"], 0)
            cases["scripts/check_roles.py"] = ([], 2)  # 无参只打印 usage 退出 2，不联网

            # 动态扫描仓库内所有 import probe_gate / runtime_http 的 skills 脚本，必须全部被矩阵覆盖。
            importers = set()
            pat = re.compile(r"^\s*(?:import\s+(?:probe_gate|runtime_http)\b|from\s+(?:probe_gate|runtime_http)\s+import)",
                             re.M)
            for py in (ROOT / "skills").rglob("*.py"):
                if py.name in ("probe_gate.py", "runtime_http.py") or "_shared" in py.parts:
                    continue
                try:
                    txt = py.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                if pat.search(txt) and "scripts" in py.parts:
                    importers.add(py.relative_to(ROOT).as_posix())
            self.assertGreaterEqual(len(importers), 5, "probe_gate/runtime_http 导入方脚本扫描结果异常少")
            missing = sorted(importers - set(cases.keys()))
            self.assertEqual(missing, [], f"冒烟表漏掉了 import probe_gate/runtime_http 的脚本：{missing}")

            self.assertTrue((ROOT / "skills" / "_shared" / "probe_gate.py").is_file(), "probe_gate.py 必须存在")
            env = sb.env(extra={"APF_SYSTEM_PAC": "0"})
            for rel, (args, expected_rc) in cases.items():
                with self.subTest(script=rel):
                    r = subprocess.run(
                        [sys.executable, "-B", str(ROOT / rel)] + args,
                        cwd=str(ROOT), env=env, capture_output=True, text=True,
                        encoding="utf-8", errors="replace", timeout=25,
                    )
                    out = (r.stdout or "") + "\n" + (r.stderr or "")
                    self.assertEqual(
                        r.returncode, expected_rc,
                        f"{rel} 最小安全调用退出码应为 {expected_rc}，实得 {r.returncode}\n{out[-600:]}")
                    self.assertNotIn("Traceback (most recent call last)", out,
                                     f"{rel} 最小安全调用不应抛出未捕获 Traceback：\n{out[-600:]}")
            self.assertTrue(perm_out.is_file() and json.loads(perm_out.read_text(encoding="utf-8")) is not None)
            self.assertTrue(route_out.is_file() and json.loads(route_out.read_text(encoding="utf-8")) is not None)

    def test_02_guard_evaluate_signature_and_action_params_role(self):
        sig = inspect.signature(capture_guard.evaluate)
        names = list(sig.parameters.keys())
        tail_want = ["role", "body_text", "filenames", "content_type", "request_key"]
        self.assertTrue(
            names[-5:] == tail_want,
            f"guard.evaluate 末尾五个参数应为 {tail_want}（向后兼容可选），实得尾部 {names[-7:]}",
        )
        self.assertEqual(sig.parameters["role"].default, "Worker")
        self.assertEqual(sig.parameters["body_text"].default, "")
        self.assertIsNone(sig.parameters["filenames"].default)
        self.assertEqual(sig.parameters["content_type"].default, "")
        self.assertEqual(sig.parameters["request_key"].default, "")

        with sb_mod.Sandbox(prefix="apf-b1-role-unit-") as sb:
            t = sb.target("role-unit")
            sb_mod.write_project(t, host="127.0.0.2", port=19991,
                                 allowed_methods=["GET", "POST"],
                                 extra_scope={"hosts": ["127.0.0.2"]})
            lease = sb_mod.make_attached_lease(t, quota=20)
            captured = []
            from core.policy import Policy
            orig_check = Policy.check

            def spy_check(self_p, action, *a, **kw):
                captured.append(action)
                return orig_check(self_p, action, *a, **kw)

            env_patch = {
                "HOME": str(sb.home), "USERPROFILE": str(sb.home),
                "APF_CONFIG_DIR": str(sb.home / ".apf"),
                "APF_TARGET": str(t), "APF_CAPTURE_ENFORCE": "1", "APF_CAPTURE_FENCING": "dsh",
                "APF_SYSTEM_PAC": "0",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False), \
                    mock.patch.object(Policy, "check", new=spy_check):
                try:
                    res = capture_guard.evaluate(
                        str(t), method="GET", url="http://127.0.0.2:19991/api/x",
                        intent_id=lease["intent_id"],
                        attempt_id=lease["headers"]["X-APF-Attempt"],
                        fencing_token=lease["headers"]["X-APF-Fencing"],
                        role="Verifier",
                    )
                except TypeError as exc:
                    self.fail(f"guard.evaluate 不接受 role 关键字参数：{exc}")
            self.assertTrue(captured, "Policy.check 未被调用到，无法验证 Action.params['role']")
            self.assertEqual(captured[-1].params.get("role"), "Verifier",
                             f"Action.params['role'] 必须是真实 role='Verifier'，实得 {captured[-1].params!r}")


class MethodsRoleBodyB1Tests(unittest.TestCase):
    def setUp(self):
        self.sb = sb_mod.Sandbox(prefix="apf-b1-mrb-")
        self.addCleanup(self.sb.close)

    def _start_mproxy(self, target, **kw):
        mp = sb_mod.start_mitmdump_direct(target, self.sb, port=sb_mod.free_port(), **kw)
        self.addCleanup(mp.stop)
        return mp

    def test_03_1_2_connect_rejected_even_explicitly_allowed(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("conn-deny")
            sb_mod.write_project(
                t, host=mock_srv.host, port=mock_srv.port,
                allowed_methods=["GET", "POST", "CONNECT", "TRACE", "TRACK"],
            )
            lease = sb_mod.make_attached_lease(t, quota=20)
            mp = self._start_mproxy(t)
            authority = f"{mock_srv.host}:{mock_srv.port}"
            conn = http.client.HTTPConnection("127.0.0.1", mp.port, timeout=10)
            try:
                hdrs = dict(lease["headers"])
                hdrs["Host"] = authority
                conn.request("CONNECT", authority, headers=hdrs)
                resp = conn.getresponse()
                st = int(resp.status)
                try:
                    resp.read(1024)
                except Exception:
                    pass
            except Exception as exc:
                st = 0
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
            self.assertGreater(st, 0, f"CONNECT 应收到 mproxy HTTP 非 2xx 拒绝而非静默超时/重置（st={st}）")
            self.assertFalse(200 <= st < 300,
                             f"即便 scope.allowed_methods 显式包含 CONNECT，mproxy 也不得允许 CONNECT 业务隧道（实得 {st}）")
            self.assertEqual(mock_srv.count, 0, "CONNECT 不得被当作已建立业务隧道转发到 Mock HTTP 服务")

    def test_04_1_2_trace_track_non2xx_and_default_fallback(self):
        self.assertEqual(set(scope_util.effective_allowed_methods({})), {"GET", "HEAD", "OPTIONS"})
        self.assertEqual(scope_util.effective_allowed_methods({"allowed_methods": ["TRACE"]}),
                         ["GET", "HEAD", "OPTIONS"])
        self.assertEqual(set(constraints.READ_ONLY_METHODS), {"GET", "HEAD", "OPTIONS"})

        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("methods-http")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "TRACE", "TRACK"])
            lease = sb_mod.make_attached_lease(t, quota=20)
            mp = self._start_mproxy(t)
            st_g, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/ok",
                                                   headers=lease["headers"])
            self.assertEqual(st_g, 200, f"显式 GET 应放行，实得 {st_g}")
            for m in ("TRACE", "TRACK"):
                st, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, m, f"{mock_srv.url}/m-{m}",
                                                     headers=lease["headers"])
                self.assertTrue(st > 0 and not (200 <= st < 300), f"{m} 必须非 2xx，实得 {st}")
            self.assertEqual(mock_srv.count, 1, f"只有 GET 能到 Mock，实得 {mock_srv.count}")

    def test_05_1_1_role_derived_from_owner_host_policy_roles_enforced(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            ep = f"{mock_srv.host}:{mock_srv.port}"
            t = self.sb.target("role-hostpol")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 extra_scope={"host_policies": {ep: {"roles": ["verifier"]}}})
            ver = sb_mod.make_attached_lease(t, worker="dsh:verifier-e2e", quota=30,
                                            intent_id="intent-role-verifier-e2e")
            wrk = sb_mod.make_attached_lease(t, worker="dsh:worker-e2e", quota=30,
                                            intent_id="intent-role-worker-e2e")
            mp = self._start_mproxy(t)

            st_v, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/api/role",
                                                   headers=ver["headers"])
            self.assertEqual(st_v, 200, f"owner 为 verifier 的租约应推导出 Verifier 角色并命中 roles=['verifier'] 放行，实得 {st_v}")
            self.assertEqual(mock_srv.count, 1, "Verifier 合法请求应到达 Mock 1 次")

            st_w, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/api/role",
                                                   headers=wrk["headers"])
            self.assertGreater(st_w, 0, "Worker 被拒时应收到 HTTP 拒绝响应")
            self.assertFalse(200 <= st_w < 300,
                             f"owner 为 worker 的租约应推导为 Worker 并被 roles=['verifier'] 拒绝，实得 {st_w}")
            self.assertEqual(mock_srv.count, 1, "Worker 被 role 策略拒绝后 Mock 命中数不得增加")

    def test_06_1_1_constraints_role_kind_planner_denied_worker_allowed(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("role-constraint")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port)
            _write_constraints(t, deny=[{"kind": "role", "value": "Planner"}])
            pln = sb_mod.make_attached_lease(t, worker="dsh:planner-sub", quota=30,
                                            intent_id="intent-role-planner-sub")
            wrk = sb_mod.make_attached_lease(t, worker="dsh:worker-ok", quota=30,
                                            intent_id="intent-role-worker-ok")
            mp = self._start_mproxy(t)

            st_w, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/api/r",
                                                   headers=wrk["headers"])
            self.assertEqual(st_w, 200, f"Worker 不应命中 kind=role Planner 约束，实得 {st_w}")
            self.assertEqual(mock_srv.count, 1)

            st_p, _, _ = sb_mod.wire_proxy_request(mp.proxy_url, "GET", f"{mock_srv.url}/api/r",
                                                   headers=pln["headers"])
            self.assertGreater(st_p, 0)
            self.assertFalse(200 <= st_p < 300, f"Planner 角色应命中 constraints deny kind=role 被拒绝，实得 {st_p}")
            self.assertEqual(mock_srv.count, 1, "Planner 被 role 约束拒绝后 Mock 命中数不得增加")

    def test_07_1_4_keyword_deny_post_json_and_form_body(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("body-keyword")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "POST"])
            _write_constraints(t, deny=[{"kind": "keyword", "value": "union select"}])
            lease = sb_mod.make_attached_lease(t, quota=40)
            mp = self._start_mproxy(t)

            bad_cases = [
                ("application/json", json.dumps({"q": "1 union select null"})),
                ("application/x-www-form-urlencoded", "q=1 union select null"),
                ("text/plain", "prefix union select suffix"),
            ]
            for ct, payload in bad_cases:
                st, _, body = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"{mock_srv.url}/api/query",
                    headers={"Content-Type": ct, **lease["headers"]}, body=payload)
                self.assertFalse(200 <= st < 300,
                                 f"POST {ct} 请求体含禁用 keyword 必须被 guard 拦截，实得 {st} body={body[:120]!r}")
            self.assertEqual(mock_srv.count, 0, "命中 body keyword deny 的请求 Mock 命中必须为 0")

            # 正向对照：不含禁用词的 JSON 与 form 正常放行
            for ct, payload in (("application/json", '{"q":"hello world"}'),
                                ("application/x-www-form-urlencoded", "a=1&b=2")):
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"{mock_srv.url}/api/query",
                    headers={"Content-Type": ct, **lease["headers"]}, body=payload)
                self.assertEqual(st, 200, f"正向对照正常请求应 200，实得 {st}")
            self.assertEqual(mock_srv.count, 2)

    def test_08_1_4_filename_deny_multipart_php_and_traversal(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("multipart-filename")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "POST"])
            _write_constraints(t, deny=[{"kind": "filename", "value": ".php"}])
            lease = sb_mod.make_attached_lease(t, quota=40)
            mp = self._start_mproxy(t)

            for fn in ("../../x.php", "..\\..\\x.php", "shell.PHP"):
                body, ct = _multipart(fn, b"<?php echo 1; ?>")
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"{mock_srv.url}/api/upload",
                    headers={"Content-Type": ct, **lease["headers"]}, body=body)
                self.assertFalse(200 <= st < 300,
                                 f"multipart 文件名 {fn} 含禁用 .php 必须拦截，实得 {st}")
            self.assertEqual(mock_srv.count, 0, "被 filename 约束拦截的上传 Mock 命中必须为 0")

            for fn in ("avatar.jpg", "notes.txt"):
                body, ct = _multipart(fn, b"hello-file")
                st, _, _ = sb_mod.wire_proxy_request(
                    mp.proxy_url, "POST", f"{mock_srv.url}/api/upload",
                    headers={"Content-Type": ct, **lease["headers"]}, body=body)
                self.assertEqual(st, 200, f"正向对照文件名 {fn} 应放行 200，实得 {st}")
            self.assertEqual(mock_srv.count, 2)

    def test_09_1_4_filenames_list_kwarg_into_action_params(self):
        with sb_mod.Sandbox(prefix="apf-b1-fnames-") as sb:
            t = sb.target("fnames-unit")
            sb_mod.write_project(t, host="127.0.0.2", port=19992,
                                 allowed_methods=["GET", "POST"])
            _write_constraints(t, deny=[{"kind": "filename", "value": ".php"}])
            lease = sb_mod.make_attached_lease(t, quota=20)
            env_patch = {
                "HOME": str(sb.home), "USERPROFILE": str(sb.home),
                "APF_CONFIG_DIR": str(sb.home / ".apf"),
                "APF_TARGET": str(t), "APF_CAPTURE_ENFORCE": "1", "APF_CAPTURE_FENCING": "dsh",
                "APF_SYSTEM_PAC": "0",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                try:
                    bad = capture_guard.evaluate(
                        str(t), method="POST", url="http://127.0.0.2:19992/api/upload",
                        intent_id=lease["intent_id"],
                        attempt_id=lease["headers"]["X-APF-Attempt"],
                        fencing_token=lease["headers"]["X-APF-Fencing"],
                        filenames=["safe.txt", "../../x.php"],
                        content_type="multipart/form-data; boundary=abc",
                        role="Worker",
                    )
                except TypeError as exc:
                    self.fail(f"guard.evaluate 不接受 filenames/content_type 参数：{exc}")
                self.assertFalse(bad.get("allowed"),
                                 f"filenames 含 '../../x.php' 应命中 filename deny '.php'，实得 {bad}")
                try:
                    good = capture_guard.evaluate(
                        str(t), method="POST", url="http://127.0.0.2:19992/api/upload",
                        intent_id=lease["intent_id"],
                        attempt_id=lease["headers"]["X-APF-Attempt"],
                        fencing_token=lease["headers"]["X-APF-Fencing"],
                        filenames=["avatar.jpg", "readme.txt"],
                        content_type="multipart/form-data; boundary=abc",
                        role="Worker",
                    )
                except TypeError as exc:
                    self.fail(f"guard.evaluate 正向对照调用抛 TypeError：{exc}")
            self.assertTrue(good.get("allowed"), f"filenames 全为安全扩展名时应放行，实得 {good}")

    def test_10_1_4_body_over_2mb_failclosed_mock_zero(self):
        with sb_mod.MockHTTPServer() as mock_srv:
            t = self.sb.target("body-2mb")
            sb_mod.write_project(t, host=mock_srv.host, port=mock_srv.port,
                                 allowed_methods=["GET", "POST"])
            _write_constraints(t, deny=[{"kind": "keyword", "value": "union select"}])
            lease = sb_mod.make_attached_lease(t, quota=20)
            mp = self._start_mproxy(t)

            # 总纲 1-4：存在 body/keyword 约束时 >2MB fail-closed（413/403）；关键字放在 2MB 之后同样拦截且 Mock=0。
            big_body = b'{"blob":"' + (b"A" * (2 * 1024 * 1024)) + b' union select null "}'
            st_big, _, body_big = sb_mod.wire_proxy_request(
                mp.proxy_url, "POST", f"{mock_srv.url}/api/big",
                headers={"Content-Type": "application/json", **lease["headers"]}, body=big_body)
            self.assertGreater(st_big, 0, "存在 keyword 约束时超限 body 必须返回 HTTP 拒绝（fail-closed），不能静默超时/重置")
            self.assertFalse(200 <= st_big < 300, f"含 keyword 约束时 >2MB body（关键字在 2MB 之后）必须拒绝，实得 {st_big}")
            self.assertEqual(mock_srv.count, 0, f"超 2MB 被拦截请求 Mock 命中必须为 0，实得 {mock_srv.count}")

            st_ok, _, _ = sb_mod.wire_proxy_request(
                mp.proxy_url, "POST", f"{mock_srv.url}/api/ok",
                headers={"Content-Type": "application/json", **lease["headers"]},
                body=b'{"blob":"small"}')
            self.assertEqual(st_ok, 200, f"正常小 body 应放行 200，实得 {st_ok}")
            self.assertEqual(mock_srv.count, 1)


if __name__ == "__main__":
    unittest.main()
