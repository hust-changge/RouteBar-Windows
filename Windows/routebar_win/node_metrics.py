"""One cancellable, session-only latency run for all node views."""
import threading

from PySide6.QtCore import QObject, Signal, Slot
from PySide6.QtWidgets import QPushButton

from . import node_probe
from .node_places import Places


def for_window(window):
    # A lane dialog opened inside the wizard shares the outer window's session.
    owner = getattr(window, "window_", window)
    if not hasattr(owner, "_node_metrics"):
        owner._node_metrics = NodeMetrics(owner)
    return owner._node_metrics


class NodeMetrics(QObject):
    changed = Signal()
    _sample = Signal(object, str, object)

    def __init__(self, window):
        super().__init__(window)
        self.places = Places()
        self.targets = {}
        self.results = {}
        self.batch = {}
        self.pending = set()
        self.cancelled = None
        self._sample.connect(self._record)

    def sync(self, feeds):
        # An ID can survive an update that changed credentials or the endpoint.
        targets = {n["id"]: (n["id"], f.get("updated"))
                   for f in feeds for n in f["nodes"]}
        if targets == self.targets:
            return
        self.targets = targets
        self.results = {key: ms for key, ms in self.results.items() if targets.get(key[0]) == key}
        if any(targets.get(k) != key for k, key in self.batch.items()):
            self.stop()
        self.changed.emit()

    @property
    def running(self):
        return self.cancelled is not None

    def start(self, keys):
        if self.running or getattr(self.parent(), "busy", False):
            return
        batch = {k[0]: k for k in keys if k and self.targets.get(k[0]) == k}
        if not batch:
            return
        self.batch = batch
        self.pending = set(batch)
        token = self.cancelled = threading.Event()
        self.changed.emit()

        def work():
            def receive(node_id, ms):
                if not token.is_set():
                    self._sample.emit(token, node_id, ms)
            self.measure(list(batch), receive, token)

        def finish(_value, _error):
            if self.cancelled is not token:
                return
            # If the engine could not start, never leave unfinished rows spinning.
            if not token.is_set():
                for node_id in self.pending:
                    self.results[batch[node_id]] = None
            self.batch = {}
            self.pending.clear()
            self.cancelled = None
            self.changed.emit()

        self.parent().background(work, finish)

    def measure(self, keys, receive, token):
        node_probe.measure(keys, receive, token)

    @Slot(object, str, object)
    def _record(self, token, node_id, ms):
        if token is not self.cancelled or token.is_set() or node_id not in self.pending:
            return
        self.pending.remove(node_id)
        self.results[self.batch[node_id]] = ms
        self.changed.emit()

    def stop(self):
        if self.running:
            self.cancelled.set()
            self.changed.emit()

    def reading(self, key):
        if self.batch.get(key[0]) == key and key[0] in self.pending:
            return ("停止中" if self.cancelled.is_set() else "测试中", "dim")
        if key not in self.results:
            return "", "dim"
        sample = self.results[key]
        if sample is None:
            return "失败", "bad"
        if isinstance(sample, node_probe.UnexpectedResponse):
            return f"! {sample.ms} ms", "bad"
        return f"{sample} ms", "good" if sample < 250 else "text"

    def warning(self, key):
        if key[0] not in self.pending and isinstance(self.results.get(key), node_probe.UnexpectedResponse):
            return "测速响应异常（未返回 HTTP 204）。耗时仅供参考，使用前请核验出口。"
        return ""


class TestAllButton(QPushButton):
    """Explicitly test all listed nodes, including those hidden by a search."""
    def __init__(self, metrics):
        super().__init__()
        self.setAutoDefault(False)
        self.metrics = metrics
        self.keys = ()
        self.clicked.connect(self.toggle_test)
        metrics.changed.connect(self.refresh)
        self.refresh()

    def bind(self, keys):
        self.keys = tuple(keys)
        self.refresh()

    def toggle_test(self):
        if self.metrics.running:
            self.metrics.stop()
        else:
            self.metrics.start(self.keys)

    def refresh(self):
        session = self.metrics
        if session.running:
            total = len(session.batch)
            stop = session.cancelled.is_set()
            self.setEnabled(not stop)
            self.setText("正在停止…" if stop else f"停止测试  {total - len(session.pending)}/{total}")
            self.setToolTip("停止本次测试，保留已完成的结果")
        else:
            self.setText("测试全部节点")
            self.setEnabled(any(session.targets.get(k[0]) == k for k in self.keys)
                            and not getattr(session.parent(), "busy", False))
            self.setToolTip(f"测试全部 {len(self.keys)} 个节点的统一延迟，包含筛选外的节点。"
                            "仅测节点响应，出口 IP 另行核验。")
