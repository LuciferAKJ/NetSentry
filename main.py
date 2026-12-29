"""Entry point for NetSentry."""

import argparse
import json
import logging
import sys
from pathlib import Path
from typing import Optional, Union

from flask import Flask

from netsentry.dashboard.app import create_app
from netsentry.dashboard.server import serve_application
from netsentry.evaluation.annotation_workflow import run_interactive_annotation_workflow
from netsentry.evaluation.flow_annotations import FlowAnnotationValidationError
from netsentry.evaluation.replay import replay_metadata_jsonl, replay_pcap, write_replay_report_json
from netsentry.evaluation.scenarios import (
    run_synthetic_benchmark,
    write_synthetic_benchmark_json,
)
from netsentry.evaluation.session_eval import (
    ManifestValidationError,
    evaluate_session_manifests,
    write_manifest_from_activity_log,
    write_session_evaluation_json,
)
from netsentry.storage.database import DatabaseError
from netsentry.storage.maintenance import (
    DEFAULT_EXPORT_LIMIT,
    export_alerts,
    export_incidents,
    inspect_database_health,
    run_database_integrity_check,
    run_wal_checkpoint,
)
from netsentry.utils.doctor import run_doctor

logger = logging.getLogger(__name__)


def _parse_port(raw_value: str) -> int:
    """Parse and validate a TCP port in the inclusive range 1..65535."""
    stripped = str(raw_value).strip()
    if not stripped or not stripped.isdigit():
        raise argparse.ArgumentTypeError(
            f"Invalid port '{raw_value}'. Port must be an integer between 1 and 65535."
        )
    port = int(stripped)
    if port < 1 or port > 65535:
        raise argparse.ArgumentTypeError(
            f"Invalid port '{raw_value}'. Port must be between 1 and 65535."
        )
    return port


def create_netsentry_app(
    db_path: Optional[Union[str, Path]] = None,
) -> Flask:
    """Initialize the NetSentry Flask application without starting capture."""
    return create_app(db_path=db_path)


def _print_replay_summary(report) -> None:
    """Print a concise human-readable summary of an offline PCAP or JSONL replay."""
    if getattr(report, "input_type", "pcap") == "metadata_jsonl":
        print("NetSentry Offline Metadata JSONL Replay Evaluation")
        print(f"JSONL Path      : {report.pcap_path}")
        if report.session_id is not None:
            print(f"Session ID      : {report.session_id}")
        if report.sidecar_status is not None:
            print(
                f"Sidecar/SHA-256 : status={report.sidecar_status}, "
                f"checksum_verified={report.checksum_verified}"
            )
    else:
        print("NetSentry Offline PCAP Replay Evaluation (Metadata-Only)")
        print(f"PCAP Path       : {report.pcap_path}")
    print(f"Status          : {'OK' if report.success else 'FAILED'}")
    print(f"Packets Read    : {report.packets_read}")
    print(f"Valid Metadata  : {report.valid_metadata_records}")
    print(f"Skipped Packets : {report.skipped_packets}")
    print(
        f"Flows Observed  : {report.total_flows_observed} "
        f"(active={report.active_flows}, completed={report.completed_flows})"
    )
    print(f"Total Alerts    : {report.total_alerts}")
    if report.alerts_by_rule:
        print(f"Alerts by Rule  : {report.alerts_by_rule}")
    if report.alerts_by_severity:
        print(f"Alerts by Sev   : {report.alerts_by_severity}")
    if report.total_replay_duration_seconds is not None:
        print(f"Duration (s)    : {report.total_replay_duration_seconds:.4f}")
    if report.throughput_packets_per_second is not None:
        print(f"Throughput (pps): {report.throughput_packets_per_second}")
    lat = report.processing_latency_ms
    if lat.sample_count > 0:
        print(
            f"Proc Latency ms : mean={lat.mean_ms} median={lat.median_ms} "
            f"p95={lat.p95_ms} p99={lat.p99_ms}"
        )
    if report.peak_memory_mb is not None:
        print(f"Peak Heap (MB)  : {report.peak_memory_mb}")
    if report.errors:
        for err in report.errors:
            print(f"Error           : {err}", file=sys.stderr)


def _fmt_metric(value: Optional[float]) -> str:
    return "N/A" if value is None else f"{value:.4f}"


def _print_benchmark_summary(result) -> None:
    """Print a concise per-split summary of the synthetic regression benchmark."""
    print("NetSentry Synthetic Metadata Rule-Regression Benchmark")
    print(f"Note            : {result.disclaimer}")
    print(f"Regression Gate : {'PASS' if result.regression_passed else 'FAIL'}")
    for split_name in ("calibration", "evaluation"):
        rep = result.splits.get(split_name)
        if rep is None:
            continue
        m = rep.aggregate_metrics
        tn_str = "N/A" if m.tn is None else str(m.tn)
        print(
            f"[{split_name}] TP={m.tp} FP={m.fp} FN={m.fn} TN={tn_str} | "
            f"Precision={_fmt_metric(m.precision)} Recall={_fmt_metric(m.recall)} "
            f"F1={_fmt_metric(m.f1)} FPR={_fmt_metric(m.false_positive_rate)} | "
            f"Latency(mean/max s)={_fmt_metric(m.mean_detection_latency_seconds)}/"
            f"{_fmt_metric(m.max_detection_latency_seconds)}"
        )
    if result.failure_reasons:
        for reason in result.failure_reasons:
            print(f"Failure         : {reason}", file=sys.stderr)


def _print_session_evaluation_summary(report) -> None:
    """Print concise per-session and per-split summaries without raw IP addresses."""
    print("NetSentry Local Session Manifest Evaluation (Metadata-Only)")
    print(f"Status          : {'PASS' if report.passed else 'FAIL'}")
    for sr in report.sessions:
        rep = sr.benchmark_report
        m = rep.aggregate_metrics
        tn_str = "N/A" if m.tn is None else str(m.tn)
        dur_str = _fmt_metric(sr.replay_summary.capture_duration_seconds)
        print(
            f"Session {sr.session_id} [{sr.split}/{sr.session_type}, bg={sr.background_policy}]: "
            f"{'PASS' if sr.passed else 'FAIL'} | "
            f"Packets={sr.replay_summary.packets_read} Dur(s)={dur_str} | "
            f"TP={m.tp} FP={m.fp} FN={m.fn} TN={tn_str} | "
            f"ObsAlerts={rep.observational_alert_count} "
            f"Alerts/hr={_fmt_metric(rep.alerts_per_hour)} "
            f"Obs/hr={_fmt_metric(rep.observational_alerts_per_hour)}"
        )
    for split_name in ("calibration", "evaluation"):
        sp = report.splits.get(split_name)
        if sp is None:
            continue
        m = sp.aggregate_metrics
        tn_str = "N/A" if m.tn is None else str(m.tn)
        print(
            f"[{split_name}] Sessions={sp.session_count} BG={','.join(sp.background_policies)} | "
            f"TP={m.tp} FP={m.fp} FN={m.fn} TN={tn_str} | "
            f"Precision={_fmt_metric(m.precision)} Recall={_fmt_metric(m.recall)} "
            f"F1={_fmt_metric(m.f1)} FPR={_fmt_metric(m.false_positive_rate)} | "
            f"Latency(mean/max s)={_fmt_metric(m.mean_detection_latency_seconds)}/"
            f"{_fmt_metric(m.max_detection_latency_seconds)} | "
            f"Dur(s)={_fmt_metric(sp.total_capture_duration_seconds)} "
            f"DistinctAlerts={sp.distinct_alerts_count} ObsAlerts={sp.observational_alert_count} "
            f"Alerts/hr={_fmt_metric(sp.alerts_per_hour)} Obs/hr={_fmt_metric(sp.observational_alerts_per_hour)}"
        )
    for lim in report.limitations:
        print(f"Note            : {lim}")


def main(argv: Optional[list[str]] = None) -> int:
    """Initialize NetSentry, run offline replay, or start the Flask API."""
    parser = argparse.ArgumentParser(
        description="NetSentry - Intelligent Network Intrusion Detection System"
    )
    parser.add_argument(
        "--serve",
        action="store_true",
        help="Start the local Flask REST API server on 127.0.0.1:5000.",
    )
    parser.add_argument(
        "--open-browser",
        action="store_true",
        help="Open the local NetSentry dashboard in the default browser after --serve starts.",
    )
    parser.add_argument(
        "--port",
        type=_parse_port,
        default=5000,
        help="Port for the local Flask server (1-65535, default: 5000).",
    )
    parser.add_argument(
        "--replay",
        type=str,
        default=None,
        help="Run offline metadata-only replay evaluation on a PCAP file.",
    )
    parser.add_argument(
        "--replay-jsonl",
        type=str,
        default=None,
        help="Run offline metadata-only replay evaluation on a finalized metadata JSONL recording.",
    )
    parser.add_argument(
        "--replay-out",
        type=str,
        default=None,
        help="Optional JSON output path for the offline replay report.",
    )
    parser.add_argument(
        "--max-packets",
        type=int,
        default=None,
        help="Optional maximum number of packets to read during --replay.",
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the offline synthetic metadata rule-regression benchmark.",
    )
    parser.add_argument(
        "--benchmark-out",
        type=str,
        default=None,
        help="Optional JSON output path for the synthetic benchmark report.",
    )
    parser.add_argument(
        "--evaluate-manifest",
        nargs="+",
        default=None,
        metavar="MANIFEST",
        help="Evaluate one or more local PCAP session manifests offline.",
    )
    parser.add_argument(
        "--evaluation-out",
        type=str,
        default=None,
        help="Optional JSON output path for the session manifest evaluation report.",
    )
    parser.add_argument(
        "--ml-bundle",
        type=str,
        default=None,
        metavar="PATH",
        help="Optional ML model bundle path for --evaluate-manifest (disabled by default).",
    )
    parser.add_argument(
        "--build-manifest",
        type=str,
        default=None,
        metavar="ACTIVITY_LOG",
        help="Convert a reviewed local activity-log JSON file into a validated session manifest.",
    )
    parser.add_argument(
        "--manifest-out",
        type=str,
        default=None,
        help="Output JSON path for --build-manifest.",
    )
    parser.add_argument(
        "--annotate-jsonl",
        type=str,
        default=None,
        metavar="JSONL",
        help="Run the controlled local human-in-the-loop flow annotation workflow on a finalized metadata JSONL recording.",
    )
    parser.add_argument(
        "--annotate-out",
        type=str,
        default=None,
        help="Optional output path for --annotate-jsonl (defaults to <stem>.annotations.json).",
    )
    parser.add_argument(
        "--annotate-inspect-only",
        action="store_true",
        help="Inspect eligible TCP/UDP annotation candidates in --annotate-jsonl without prompting or writing a sidecar.",
    )
    parser.add_argument(
        "--profile-memory",
        action="store_true",
        help="Enable tracemalloc heap profiling for offline --replay or --evaluate-manifest.",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=None,
        help="Optional SQLite database path for --db-* or --export-* commands.",
    )
    parser.add_argument(
        "--db-diagnostics",
        action="store_true",
        help="Run read-only SQLite database diagnostics without starting the server.",
    )
    parser.add_argument(
        "--db-integrity-check",
        action="store_true",
        help="Run read-only SQLite PRAGMA integrity_check without starting the server.",
    )
    parser.add_argument(
        "--db-wal-checkpoint",
        action="store_true",
        help="Explicitly run PRAGMA wal_checkpoint when no monitoring session is active.",
    )
    parser.add_argument(
        "--checkpoint-mode",
        type=str,
        default="PASSIVE",
        choices=["PASSIVE", "FULL", "RESTART", "TRUNCATE"],
        help="WAL checkpoint mode for --db-wal-checkpoint (default: PASSIVE).",
    )
    parser.add_argument(
        "--export-alerts",
        type=str,
        default=None,
        metavar="PATH",
        help="Export stored alerts to a local JSON or CSV file.",
    )
    parser.add_argument(
        "--export-incidents",
        type=str,
        default=None,
        metavar="PATH",
        help="Export stored incidents to a local JSON or CSV file.",
    )
    parser.add_argument(
        "--export-format",
        type=str,
        default="json",
        choices=["json", "csv"],
        help="Output format for --export-alerts / --export-incidents (default: json).",
    )
    parser.add_argument(
        "--export-limit",
        type=int,
        default=DEFAULT_EXPORT_LIMIT,
        help=f"Maximum records to export (default: {DEFAULT_EXPORT_LIMIT}).",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow --export-alerts / --export-incidents to overwrite an existing file.",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Run read-only environment, dependency, capture, DB, and frontend diagnostics.",
    )
    parser.add_argument(
        "--format",
        type=str,
        default="text",
        choices=["text", "json"],
        dest="output_format",
        help="Output format for --doctor and --db-* commands (default: text).",
    )
    args = parser.parse_args(argv)

    if args.doctor:
        if args.serve:
            print(
                "Error: --doctor cannot be combined with --serve.",
                file=sys.stderr,
            )
            return 2
        res = run_doctor(db_path=args.db_path)
        if args.output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            print(f"NetSentry Doctor ({res['status'].upper()})")
            for chk in res["checks"]:
                print(f"[{chk['status']}] {chk['name']}: {chk['detail']}")
        return 1 if res["status"] == "fail" else 0

    if args.db_diagnostics or args.db_integrity_check or args.db_wal_checkpoint:
        if args.serve:
            print(
                "Error: --db-* maintenance commands cannot be combined with --serve.",
                file=sys.stderr,
            )
            return 2
        try:
            if args.db_wal_checkpoint:
                res = run_wal_checkpoint(
                    db_path=args.db_path, mode=args.checkpoint_mode
                )
            elif args.db_integrity_check:
                res = run_database_integrity_check(db_path=args.db_path)
            else:
                res = inspect_database_health(db_path=args.db_path)
        except (TypeError, ValueError) as exc:
            print(f"Database command error: {exc}", file=sys.stderr)
            return 2

        if args.output_format == "json":
            print(json.dumps(res, indent=2))
        else:
            print(f"Operation : {res['operation']}")
            print(f"Status    : {res['status']}")
            print(f"DB Path   : {res['database_path']}")
            if res.get("error"):
                print(f"Error     : {res['error']}", file=sys.stderr)
        return 1 if res["status"] in {"failed", "refused"} else 0

    if args.export_alerts is not None or args.export_incidents is not None:
        if args.serve:
            print(
                "Error: --export-* commands cannot be combined with --serve.",
                file=sys.stderr,
            )
            return 2
        if args.export_alerts is not None and args.export_incidents is not None:
            print(
                "Error: specify either --export-alerts or --export-incidents per invocation.",
                file=sys.stderr,
            )
            return 2
        try:
            if args.export_alerts is not None:
                res = export_alerts(
                    args.export_alerts,
                    db_path=args.db_path,
                    export_format=args.export_format,
                    max_records=args.export_limit,
                    overwrite=args.overwrite,
                )
            else:
                res = export_incidents(
                    args.export_incidents,
                    db_path=args.db_path,
                    export_format=args.export_format,
                    max_records=args.export_limit,
                    overwrite=args.overwrite,
                )
        except (DatabaseError, FileExistsError, OSError, TypeError, ValueError) as exc:
            print(f"Export error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Exported {res['count']} {res['resource']} ({res['format']}) -> {res['output_path']}"
            + (" [truncated]" if res["truncated"] else "")
        )
        return 0

    if args.annotate_jsonl is not None:
        if (
            args.serve
            or args.replay is not None
            or args.replay_jsonl is not None
            or args.benchmark
            or args.evaluate_manifest is not None
            or args.build_manifest is not None
        ):
            print(
                "Error: --annotate-jsonl cannot be combined with --serve, --replay, --replay-jsonl, --benchmark, --evaluate-manifest, or --build-manifest.",
                file=sys.stderr,
            )
            return 2
        try:
            run_interactive_annotation_workflow(
                args.annotate_jsonl,
                output_path=args.annotate_out,
                inspect_only=args.annotate_inspect_only,
            )
        except (FlowAnnotationValidationError, ValueError, OSError) as exc:
            print(f"Annotation workflow error: {exc}", file=sys.stderr)
            return 1
        return 0

    if args.build_manifest is not None:
        if (
            args.serve
            or args.replay is not None
            or args.replay_jsonl is not None
            or args.benchmark
            or args.evaluate_manifest is not None
        ):
            print(
                "Error: --build-manifest cannot be combined with --serve, --replay, --replay-jsonl, --benchmark, or --evaluate-manifest.",
                file=sys.stderr,
            )
            return 2
        if args.manifest_out is None:
            print(
                "Error: --build-manifest requires --manifest-out.",
                file=sys.stderr,
            )
            return 2
        try:
            manifest = write_manifest_from_activity_log(
                args.build_manifest, args.manifest_out
            )
        except (ManifestValidationError, ValueError, OSError) as exc:
            print(f"Activity log error: {exc}", file=sys.stderr)
            return 1
        print(
            f"Generated manifest {manifest.session_id} ({manifest.split}, "
            f"{len(manifest.expected_events)} expected event(s), "
            f"background_policy={manifest.background_policy}) -> {manifest.manifest_path}"
        )
        return 0

    if args.ml_bundle is not None and args.evaluate_manifest is None:
        print(
            "Error: --ml-bundle can only be used with --evaluate-manifest.",
            file=sys.stderr,
        )
        return 2

    if args.evaluate_manifest is not None:
        if args.serve or args.replay is not None or args.benchmark:
            print(
                "Error: --evaluate-manifest cannot be combined with --serve, --replay, or --benchmark.",
                file=sys.stderr,
            )
            return 2
        try:
            eval_report = evaluate_session_manifests(
                args.evaluate_manifest,
                measure_memory=args.profile_memory,
                ml_bundle_path=args.ml_bundle,
            )
        except (ManifestValidationError, ValueError, FileNotFoundError, OSError) as exc:
            print(f"Manifest/ML evaluation error: {exc}", file=sys.stderr)
            return 1
        _print_session_evaluation_summary(eval_report)
        if args.evaluation_out is not None:
            try:
                out_path = write_session_evaluation_json(
                    eval_report, args.evaluation_out
                )
                print(f"JSON Report     : {out_path}")
            except OSError as exc:
                print(f"Failed to write JSON report: {exc}", file=sys.stderr)
                return 1
        return 0 if eval_report.passed else 1

    if args.benchmark:
        if args.serve or args.replay is not None:
            print(
                "Error: --benchmark cannot be combined with --serve or --replay.",
                file=sys.stderr,
            )
            return 2
        result = run_synthetic_benchmark()
        _print_benchmark_summary(result)
        if args.benchmark_out is not None:
            try:
                out_path = write_synthetic_benchmark_json(
                    result, args.benchmark_out
                )
                print(f"JSON Report     : {out_path}")
            except OSError as exc:
                print(f"Failed to write JSON report: {exc}", file=sys.stderr)
                return 1
        return 0 if result.regression_passed else 1

    if args.replay_jsonl is not None:
        if (
            args.serve
            or args.replay is not None
            or args.benchmark
            or args.evaluate_manifest is not None
        ):
            print(
                "Error: --replay-jsonl cannot be combined with --serve, --replay, --benchmark, or --evaluate-manifest.",
                file=sys.stderr,
            )
            return 2
        try:
            report = replay_metadata_jsonl(
                args.replay_jsonl,
                max_packets=args.max_packets,
                measure_memory=args.profile_memory,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        _print_replay_summary(report)
        if args.replay_out is not None:
            try:
                out_path = write_replay_report_json(report, args.replay_out)
                print(f"JSON Report     : {out_path}")
            except OSError as exc:
                print(f"Failed to write JSON report: {exc}", file=sys.stderr)
                return 1
        return 0 if report.success else 1

    if args.replay is not None:
        if args.serve:
            print(
                "Error: --replay cannot be combined with --serve.",
                file=sys.stderr,
            )
            return 2
        try:
            report = replay_pcap(
                args.replay,
                max_packets=args.max_packets,
                measure_memory=args.profile_memory,
            )
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        _print_replay_summary(report)
        if args.replay_out is not None:
            try:
                out_path = write_replay_report_json(report, args.replay_out)
                print(f"JSON Report     : {out_path}")
            except OSError as exc:
                print(f"Failed to write JSON report: {exc}", file=sys.stderr)
                return 1
        return 0 if report.success else 1

    if args.open_browser and not args.serve:
        print(
            "Error: --open-browser requires --serve.",
            file=sys.stderr,
        )
        return 2

    if args.serve and args.profile_memory:
        print(
            "Error: --profile-memory cannot be combined with --serve.",
            file=sys.stderr,
        )
        return 2

    print(
        "NetSentry - Intelligent Network Intrusion Detection and Traffic Monitoring System"
    )
    try:
        app = create_netsentry_app(db_path=args.db_path)
    except (ValueError, DatabaseError, RuntimeError) as exc:
        logger.error("NetSentry startup failed: %s", exc)
        print(f"Startup error: {exc}", file=sys.stderr)
        return 1

    print("Application initialized successfully.")

    if args.serve:
        try:
            serve_application(
                app,
                host="127.0.0.1",
                port=args.port,
                open_browser=args.open_browser,
            )
        except (RuntimeError, ValueError, OSError) as exc:
            logger.error("NetSentry server failed: %s", exc)
            print(f"Server error: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
