"""Wires sensors -> detector -> correlator -> policy -> db -> websocket."""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .correlate import Correlator
from .db import Database
from .demo.generator import DemoGenerator
from .detector.base import DetectorInputError
from .detector import build_detector
from .directory import build_directory
from .domains import DomainTracker
from .health import HealthMonitor
from .policy import PolicyEngine
from .response.base import build_adapter
from .response.domain_blocker import DomainBlocker
from .sensors.flow_aggregator import ClosedFlow, FlowAggregator
from .sensors.suricata_tail import SuricataTailer, parse_alert
from .sensors.tshark_capture import Packet, TsharkCapture, _resolve_tshark_path
from .settings import Settings

log = logging.getLogger("sentinelnet.pipeline")


class Pipeline:
    def __init__(
        self,
        settings: Settings,
        mode: str = "demo",
        pcap_path: str | None = None,
        broadcast: Callable[[dict], None] | None = None,
    ):
        assert mode in ("demo", "pcap", "live"), mode
        self.settings = settings
        self.mode = mode
        self.pcap_path = pcap_path
        self.broadcast = broadcast or (lambda msg: None)

        self.db = Database(
            settings.db_path,
            settings.database.retention_days,
            alert_threshold=settings.thresholds.alert,
        )
        # model connection log lives next to the sqlite db: <base>/data/model.log
        model_log = settings.resolve("data/model.log")
        self.detector = build_detector(
            settings.model_path,
            settings.model_meta_path,
            settings.model.benign_label,
            log_path=model_log,
        )
        self.adapter = build_adapter(
            settings.response.adapter, dry_run=settings.response.dry_run,
            state_dir=settings.resolve("data/isolation"),
        )
        self.directory = build_directory(settings, self.db)
        self.correlator = Correlator(self.db)
        self.domains = DomainTracker(settings, self.db)
        self.policy = PolicyEngine(settings, self.db, self.adapter, self.broadcast)
        self.domain_blocker = DomainBlocker(settings, self.db, self.adapter)

        self.aggregator = FlowAggregator(
            idle_timeout_s=settings.capture.idle_timeout_s,
            active_timeout_s=settings.capture.active_timeout_s,
            max_open_flows=settings.capture.max_open_flows,
            on_close=self._on_closed_flow,
        )
        self._log_feature_compat()
        self.capture: TsharkCapture | None = None
        self.tailer: SuricataTailer | None = None
        self.generator: DemoGenerator | None = None

        self.health = HealthMonitor(
            settings, self.db, self.detector, mode,
            adapter=self.adapter, directory=self.directory,
            domain_blocker=self.domain_blocker,
        )
        self.health.on_change = lambda snap: self.broadcast({"type": "health", "data": snap})
        self.policy.health_provider = self.health.snapshot

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_pkt_ts: float | None = None
        self._last_kpi_broadcast = 0.0
        self._unscored = 0
        self._scored = 0

    # ----------------------------------------------------------------- start
    def _log_feature_compat(self) -> None:
        """Compare FlowAggregator feature names with model_meta; log to model.log."""
        import logging as _logging

        mlog = _logging.getLogger("sentinelnet.model")
        meta = getattr(self.detector, "meta", None)
        if meta is None:
            mlog.info(
                "FEATURE COMPAT: detector unavailable (%s) - skipped feature check",
                self.detector.status()[1],
            )
            return
        # Build a throwaway ClosedFlow-shaped feature dict via a dummy open flow
        from .sensors.tshark_capture import Packet

        probe = FlowAggregator(idle_timeout_s=10, active_timeout_s=60, max_open_flows=10)
        probe.add_packet(Packet(ts=1.0, src="10.0.0.99", dst="10.0.0.1", proto="TCP",
                                sport=12345, dport=80, length=100, tcp_flags=0x02, window=65535))
        closed = probe.poll(now=2.0) or probe.flush()
        if not closed:
            mlog.warning("FEATURE COMPAT: could not build a probe flow for comparison")
            return
        agg_feats = set(closed[0].features.keys())
        model_feats = set(meta.feature_names)
        missing_in_agg = sorted(model_feats - agg_feats)
        extra_in_agg = sorted(agg_feats - model_feats)
        if not missing_in_agg and not extra_in_agg:
            mlog.info(
                "FEATURE COMPAT OK: flow_aggregator feature set matches model_meta "
                "exactly (%d features)", len(model_feats),
            )
        elif missing_in_agg:
            mlog.warning(
                "FEATURE COMPAT MISMATCH: model needs %d features, aggregator "
                "produces %d | missing_in_aggregator=%s | extra_in_aggregator=%s",
                len(model_feats), len(agg_feats),
                missing_in_agg[:20], extra_in_agg[:20],
            )
        else:
            mlog.info(
                "FEATURE COMPAT OK: all model features present (%d); "
                "aggregator also provides %d extra feature(s) for other models",
                len(model_feats), len(extra_in_agg),
            )
            mlog.info(
                "FEATURE COMPAT HINT: aggregator exposes extra features for other "
                "models (e.g. Isolation Forest); RF model_meta is unchanged"
            )

    def start(self) -> None:
        self.correlator.prime_from_db()

        if self.mode == "demo":
            self.generator = DemoGenerator(
                self.settings, self.db, self.policy, self.broadcast,
                on_alert=self._on_alert,
            )
            if self.db.counts()["flows"] < 100:
                self.generator.seed_history()
            self.generator.start()
        elif self.mode == "pcap":
            if not self.pcap_path:
                raise ValueError("--pcap requires a file")
            self.capture = TsharkCapture(
                self.settings.capture.tshark_path, "", self.settings.capture.capture_filter,
                on_packet=self._on_packet, pcap_file=self.pcap_path,
            )
            self.capture.start()
        else:  # live
            iface = self.settings.capture.interface
            if iface == "auto":
                from . import discovery

                tshark = _resolve_tshark_path(self.settings.capture.tshark_path)
                name, reason = discovery.auto_interface(tshark)
                if name:
                    log.info("interface auto: %s", reason)
                    iface = name
                else:
                    log.error("interface auto: %s", reason)
            self.capture = TsharkCapture(
                self.settings.capture.tshark_path,
                iface,
                self.settings.capture.capture_filter,
                on_packet=self._on_packet,
            )
            self.capture.start()
            self.tailer = SuricataTailer(
                self.settings.eve_path, on_event=self._on_suricata,
                stale_after_s=self.settings.suricata.stale_after_s,
            )
            self.tailer.start()

        self.health.capture = self.capture
        self.health.tailer = self.tailer
        self.domain_blocker.start()
        self.health.poll()

        self._thread = threading.Thread(target=self._maintenance, name="pipeline", daemon=True)
        self._thread.start()
        log.info("pipeline started in %s mode", self.mode)

    def stop(self) -> None:
        self._stop.set()
        if self.capture:
            self.capture.stop()
        if self.tailer:
            self.tailer.stop()
        if self.generator:
            self.generator.stop()
        self.domain_blocker.stop()
        if self.mode == "pcap":
            for f in self.aggregator.flush():
                self._on_closed_flow(f)
        if self._thread:
            self._thread.join(timeout=5)
        self.db.close()

    # -------------------------------------------------------------- packets
    def _on_packet(self, pkt: Packet) -> None:
        self._last_pkt_ts = pkt.ts
        self.domains.on_packet(pkt)
        # domain blocklist fallback: block resolved IPs of a blocked domain
        try:
            self.domain_blocker.on_packet(pkt)
        except Exception:
            log.exception("domain blocker packet hook failed")
        for flow in self.aggregator.add_packet(pkt):
            self._on_closed_flow(flow)

    def _on_closed_flow(self, flow: ClosedFlow) -> None:
        """Score (when a model is available), store, correlate, escalate."""
        if not self.detector.available:
            self._unscored += 1
            if self._unscored == 1:
                log.warning("flow discarded - detector unavailable: %s",
                            self.detector.status()[1])
            return
        try:
            det = self.detector.predict(flow.features)
        except DetectorInputError as e:
            self._unscored += 1
            if self._unscored <= 3:
                log.warning("cannot score flow: %s", e)
            return
        self._record_flow(flow, det)

    def _record_flow(self, flow: ClosedFlow, det) -> dict | None:
        """Store a scored flow, evaluate policy, correlate, broadcast anomaly.

        Shared by the live/pcap path and the simulation harness (which may
        supply a forced score for threshold testing)."""
        now = time.time()
        flow_id = self.db.insert_flow({
            "ts_start": flow.start_ts,
            "ts_end": flow.end_ts,
            "scored_at": now,
            "src_ip": flow.src_ip,
            "dst_ip": flow.dst_ip,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "proto": flow.proto,
            "bytes": flow.bytes,
            "packets": flow.packets,
            "ingress": 1 if self.settings.in_monitored_subnet(flow.dst_ip) else 0,
            "attack_score": det.attack_score,
            "predicted_class": det.predicted_class,
        })
        self._scored += 1

        incident = self.policy.evaluate(flow, det)
        self.correlator.on_flow(
            flow_id, flow.src_ip, flow.dst_ip, flow.src_port or 0,
            flow.dst_port or 0, flow.proto, flow.end_ts,
            incident_id=incident["id"] if incident else None,
        )
        if det.attack_score >= self.settings.thresholds.alert:
            self.broadcast({
                "type": "anomaly",
                "data": {"src_ip": flow.src_ip, "dst_ip": flow.dst_ip,
                         "attack_score": det.attack_score,
                         "predicted_class": det.predicted_class, "ts": flow.end_ts},
            })
        return incident

    # ------------------------------------------------------------- suricata
    def _on_suricata(self, obj: dict) -> None:
        if obj.get("event_type") == "alert":
            row = parse_alert(obj)
            if row:
                self._on_alert(row)
        elif obj.get("event_type") == "dns":
            # network-contact visibility: DNS queries Suricata saw
            self.domains.on_suricata_event(obj)
        # event_type == "flow" is a cross-check on the TShark flows (stored by Suricata
        # itself); we keep alerts as the correlated source of truth for now.

    def _on_alert(self, row: dict) -> None:
        alert_id = row.get("id") or self.db.insert_alert(row)
        row = dict(row, id=alert_id)
        linked = self.correlator.on_alert(row)
        self.broadcast({
            "type": "alert",
            "data": {"id": alert_id, "ts": row.get("ts"),
                     "signature": row.get("signature"), "src_ip": row.get("src_ip"),
                     "dst_ip": row.get("dst_ip"), "severity": row.get("severity"),
                     "linked_flows": len(linked)},
        })

    # ---------------------------------------------------------- maintenance
    def _maintenance(self) -> None:
        last_ttl = 0.0
        last_purge = 0.0
        while not self._stop.is_set():
            time.sleep(1.0)
            now = time.time()

            # close idle/active flows
            ref_now = now if self.mode == "live" else (self._last_pkt_ts or now)
            if self.mode != "demo":
                for flow in self.aggregator.poll(ref_now):
                    self._on_closed_flow(flow)

            if now - last_ttl >= 15:
                last_ttl = now
                try:
                    self.policy.expire_isolations(now)
                except Exception:
                    log.exception("isolation expiry failed")
                try:
                    self.domain_blocker.expire_dst_blocks(now)
                except Exception:
                    log.exception("domain dst-block expiry failed")

            snap = self.health.poll()

            if now - self._last_kpi_broadcast >= 5:
                self._last_kpi_broadcast = now
                self.broadcast({
                    "type": "kpi",
                    "data": {"ts": now, "scored": self._scored,
                             "unscored": self._unscored,
                             "open_flows": self.aggregator.open_count,
                             "health": snap["status"]},
                })

            if now - last_purge >= 3600:
                last_purge = now
                try:
                    purged = self.db.purge_old(now)
                    if purged:
                        log.info("retention purge removed %s rows", purged)
                except Exception:
                    log.exception("retention purge failed")

            if self.mode == "pcap" and self.capture and self.capture.finished:
                log.info("pcap replay complete: %s flows scored, %s discarded",
                         self._scored, self._unscored)
                self.broadcast({"type": "pcap_done",
                                "data": {"scored": self._scored,
                                         "unscored": self._unscored}})
                break
