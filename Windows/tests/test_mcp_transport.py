"""MCP wire checks with real anonymous pipes and an in-memory backend."""
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading
import unittest


BACKEND = Path(__file__).resolve().parents[2] / "Backend"
FIXTURE = """
import sys, time
sys.path.insert(0, sys.argv[1])
import mcp_stdio

class Local:
    def settings(self):
        return True, 'control'
    def tools(self):
        return [dict(name='echo', inputSchema=dict(type='object'))]
    def call(self, name, args):
        if args.get('slow'):
            time.sleep(.4)
        return args

mcp_stdio.serve(Local())
"""
COMMAND = [sys.executable, "-IB", "-c", FIXTURE, str(BACKEND)]


def request(rid, method, **params):
    frame = dict(jsonrpc="2.0", method=method, params=params)
    if rid is not None:
        frame["id"] = rid
    return json.dumps(frame, ensure_ascii=False).encode("utf-8") + b"\n"


HELLO = (request(0, "initialize", protocolVersion="2025-11-25", capabilities={},
                 clientInfo={"name": "codex", "version": "test"})
         + request(None, "notifications/initialized"))


class Transport(unittest.TestCase):
    def exchange(self, data):
        run = subprocess.run(COMMAND, input=data, capture_output=True, timeout=6, check=True)
        self.assertEqual(run.stderr, b"")
        self.assertNotIn(b"\r", run.stdout)
        return [json.loads(frame) for frame in run.stdout.decode("utf-8").splitlines()]

    def test_live_pipe_handles_ping_and_completed_call_before_eof(self):
        with subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            frames = queue.Queue()

            def read_frames():
                for raw in child.stdout:
                    frames.put(raw)

            reader = threading.Thread(target=read_frames, daemon=True)
            reader.start()

            def receive():
                return json.loads(frames.get(timeout=4).decode("utf-8"))

            try:
                child.stdin.write(HELLO + request(1, "tools/list"))
                child.stdin.flush()
                self.assertEqual(receive()["result"]["protocolVersion"], "2025-11-25")
                self.assertEqual(receive()["result"]["tools"][0]["name"], "echo")
                args = {"slow": True, "name": "应用分流 · 线路一"}
                child.stdin.write(request(2, "tools/call", name="echo", arguments=args)
                                  + request(3, "ping"))
                child.stdin.flush()
                self.assertEqual(receive()["id"], 3)
                self.assertEqual(receive()["result"]["structuredContent"], args)
                child.stdin.close()
                self.assertEqual(child.wait(timeout=4), 0)
                reader.join(timeout=2)
                self.assertFalse(reader.is_alive())
                self.assertTrue(frames.empty())
                self.assertEqual(child.stderr.read(), b"")
            finally:
                if child.poll() is None:
                    child.kill()

    def test_oversize_and_malformed_frames_do_not_consume_next_line(self):
        frames = self.exchange(b"x" * (256 * 1024 + 1) + b"\n\x1a\n\xff\n"
                               + request(4, "ping") + request(5, "ping")[:-1])
        self.assertEqual([f["error"]["code"] for f in frames[:-1]], [-32600, -32700, -32700])
        self.assertEqual(frames[-1]["id"], 4)

    def test_complete_large_utf8_call_drained_on_parent_eof(self):
        args = {"label": "香港🛫" * 18000}
        frames = self.exchange(HELLO + request("请求", "tools/call", name="echo", arguments=args))
        self.assertEqual([f["id"] for f in frames], [0, "请求"])
        self.assertEqual(json.loads(frames[1]["result"]["content"][0]["text"]), args)

    def test_closed_output_does_not_wait_for_open_input(self):
        with subprocess.Popen(COMMAND, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE) as child:
            try:
                child.stdout.close()
                child.stdin.write(HELLO)
                child.stdin.flush()
                self.assertEqual(child.wait(timeout=4), 0)
                self.assertEqual(child.stderr.read(), b"")
            finally:
                if child.poll() is None:
                    child.kill()


if __name__ == "__main__":
    unittest.main()
