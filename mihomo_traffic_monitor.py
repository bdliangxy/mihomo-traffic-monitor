#!/usr/bin/env python3
"""Persistent terminal traffic monitor for Clash Verge Rev / Mihomo.

This program polls Mihomo's /connections endpoint, converts per-connection
cumulative counters into deltas, and stores proxy-only totals in SQLite.
It intentionally uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import ntpath
import os
import shutil
import sqlite3
import sys
import time
import unicodedata
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable


APP_VERSION = "1.1.0"
DEFAULT_EXCLUDED_OUTBOUNDS = ("DIRECT", "REJECT", "REJECT-DROP")


@dataclass
class Config:
    controller: str = "http://127.0.0.1:9090"
    secret: str = ""
    database: str = "data/traffic.db"
    sample_interval: float = 1.0
    screen_refresh: float = 2.0
    request_timeout: float = 3.0
    retry_max: float = 15.0
    top: int = 15
    view: str = "all"
    missing_grace_samples: int = 3
    disable_quick_edit: bool = True
    excluded_outbounds: tuple[str, ...] = DEFAULT_EXCLUDED_OUTBOUNDS


def normalize_controller(value: str) -> str:
    value = value.strip().rstrip("/")
    if not value.startswith(("http://", "https://")):
        value = "http://" + value
    if value.endswith("/connections"):
        value = value[: -len("/connections")]
    return value


def load_config(path: Path) -> Config:
    config = Config()
    if path.exists():
        try:
            raw = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"无法读取配置文件 {path}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("配置文件顶层必须是 JSON 对象")
        for key in (
            "controller", "secret", "database", "sample_interval",
            "screen_refresh", "request_timeout", "retry_max", "top", "view",
            "missing_grace_samples", "disable_quick_edit",
        ):
            if key in raw:
                setattr(config, key, raw[key])
        if "excluded_outbounds" in raw:
            value = raw["excluded_outbounds"]
            if not isinstance(value, list) or not all(isinstance(x, str) for x in value):
                raise ValueError("excluded_outbounds 必须是字符串数组")
            config.excluded_outbounds = tuple(value)

    config.controller = normalize_controller(str(config.controller))
    config.secret = str(config.secret)
    db_path = Path(str(config.database))
    if not db_path.is_absolute():
        db_path = (path.parent / db_path).resolve()
    config.database = str(db_path)
    config.sample_interval = max(0.2, float(config.sample_interval))
    config.screen_refresh = max(0.2, float(config.screen_refresh))
    config.request_timeout = max(0.2, float(config.request_timeout))
    config.retry_max = max(config.sample_interval, float(config.retry_max))
    config.top = max(1, min(100, int(config.top)))
    config.view = str(config.view).lower()
    if config.view not in {"all", "today", "session", "clear"}:
        raise ValueError("view 只能是 all、today、session 或 clear")
    config.missing_grace_samples = max(1, int(config.missing_grace_samples))
    config.disable_quick_edit = bool(config.disable_quick_edit)
    config.excluded_outbounds = tuple(x.strip().upper() for x in config.excluded_outbounds)
    return config


def apply_cli_overrides(config: Config, args: argparse.Namespace) -> Config:
    if args.controller:
        config.controller = normalize_controller(args.controller)
    if args.secret is not None:
        config.secret = args.secret
    if args.database:
        config.database = str(Path(args.database).resolve())
    if args.interval is not None:
        config.sample_interval = max(0.2, args.interval)
    if args.refresh is not None:
        config.screen_refresh = max(0.2, args.refresh)
    if args.top is not None:
        config.top = max(1, min(100, args.top))
    if args.view:
        config.view = args.view
    return config


class MihomoClient:
    def __init__(self, controller: str, secret: str, timeout: float):
        self.url = normalize_controller(controller) + "/connections"
        self.secret = secret
        self.timeout = timeout

    def fetch_connections(self) -> list[dict[str, Any]]:
        headers = {"Accept": "application/json", "User-Agent": f"mihomo-traffic-monitor/{APP_VERSION}"}
        if self.secret:
            headers["Authorization"] = f"Bearer {self.secret}"
        request = urllib.request.Request(self.url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as exc:
            if exc.code == 401:
                raise RuntimeError("认证失败（HTTP 401），请检查 external-controller secret") from exc
            raise RuntimeError(f"Mihomo API 返回 HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            reason = getattr(exc, "reason", exc)
            raise RuntimeError(f"无法连接 Mihomo API：{reason}") from exc
        except (TimeoutError, json.JSONDecodeError, OSError) as exc:
            raise RuntimeError(f"读取 Mihomo API 失败：{exc}") from exc

        connections = payload.get("connections") if isinstance(payload, dict) else None
        if not isinstance(connections, list):
            raise RuntimeError("API 响应中没有有效的 connections 数组")
        return [item for item in connections if isinstance(item, dict)]


def safe_counter(value: Any) -> int:
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


def connection_details(conn: dict[str, Any]) -> dict[str, Any] | None:
    connection_id = str(conn.get("id") or "").strip()
    if not connection_id:
        return None
    metadata = conn.get("metadata") if isinstance(conn.get("metadata"), dict) else {}
    chains = conn.get("chains") if isinstance(conn.get("chains"), list) else []
    chains = [str(x).strip() for x in chains if str(x).strip()]
    host = str(metadata.get("host") or "").strip().lower().rstrip(".")
    destination_ip = str(metadata.get("destinationIP") or "").strip()
    target = host or destination_ip or "未知目标"
    target_kind = "域名" if host else ("IP" if destination_ip else "未知")

    process = str(metadata.get("process") or "").strip()
    process_path = str(metadata.get("processPath") or "").strip()
    if not process and process_path:
        process = ntpath.basename(process_path) or process_path
    process = process or "未知进程"
    node = chains[0] if chains else ""

    fingerprint_fields = {
        "id": connection_id,
        "start": conn.get("start"),
        "network": metadata.get("network"),
        "type": metadata.get("type"),
        "sourceIP": metadata.get("sourceIP"),
        "sourcePort": metadata.get("sourcePort"),
        "destinationIP": destination_ip,
        "destinationPort": metadata.get("destinationPort"),
        "host": host,
    }
    fingerprint = hashlib.sha256(
        json.dumps(fingerprint_fields, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    return {
        "id": connection_id,
        "fingerprint": fingerprint,
        "upload": safe_counter(conn.get("upload")),
        "download": safe_counter(conn.get("download")),
        "target": target,
        "target_kind": target_kind,
        "process": process,
        "node": node,
        "chains": chains,
    }


class TrafficDatabase:
    def __init__(self, path: str, excluded_outbounds: Iterable[str], missing_grace_samples: int = 3):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.path)
        self.conn.row_factory = sqlite3.Row
        self.excluded = {x.strip().upper() for x in excluded_outbounds}
        self.missing_grace_samples = max(1, missing_grace_samples)
        self.session: dict[tuple[str, str], list[int]] = {}
        self.session_target_nodes: dict[tuple[str, str], list[int]] = {}
        self.rates: dict[tuple[str, str], list[float]] = {}
        self._last_rate_snapshot_at: float | None = None
        self._setup()

    def _setup(self) -> None:
        self.conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS active_connections (
                connection_id TEXT PRIMARY KEY,
                fingerprint TEXT NOT NULL,
                upload INTEGER NOT NULL,
                download INTEGER NOT NULL,
                last_seen REAL NOT NULL,
                miss_count INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS traffic_totals (
                dimension TEXT NOT NULL,
                item_key TEXT NOT NULL,
                upload INTEGER NOT NULL DEFAULT 0,
                download INTEGER NOT NULL DEFAULT 0,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                PRIMARY KEY (dimension, item_key)
            );
            CREATE TABLE IF NOT EXISTS traffic_daily (
                day TEXT NOT NULL,
                dimension TEXT NOT NULL,
                item_key TEXT NOT NULL,
                upload INTEGER NOT NULL DEFAULT 0,
                download INTEGER NOT NULL DEFAULT 0,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                PRIMARY KEY (day, dimension, item_key)
            );
            CREATE TABLE IF NOT EXISTS target_nodes (
                target TEXT NOT NULL,
                node TEXT NOT NULL,
                upload INTEGER NOT NULL DEFAULT 0,
                download INTEGER NOT NULL DEFAULT 0,
                last_seen REAL NOT NULL,
                PRIMARY KEY (target, node)
            );
            CREATE TABLE IF NOT EXISTS target_nodes_daily (
                day TEXT NOT NULL,
                target TEXT NOT NULL,
                node TEXT NOT NULL,
                upload INTEGER NOT NULL DEFAULT 0,
                download INTEGER NOT NULL DEFAULT 0,
                last_seen REAL NOT NULL,
                PRIMARY KEY (day, target, node)
            );
            """
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def clear_data(self) -> None:
        """Remove all persisted traffic and connection baselines, keeping the DB file."""
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            for table in (
                "active_connections",
                "traffic_totals",
                "traffic_daily",
                "target_nodes",
                "target_nodes_daily",
            ):
                self.conn.execute(f"DELETE FROM {table}")
            self.conn.commit()
        except Exception:
            self.conn.rollback()
            raise
        self.session.clear()
        self.session_target_nodes.clear()
        self.rates.clear()
        self._last_rate_snapshot_at = None

    @staticmethod
    def _delta(current: int, previous: int | None) -> int:
        if previous is None or current < previous:
            return current
        return current - previous

    def _add_total(self, dimension: str, key: str, upload: int, download: int, now: float, day: str) -> None:
        self.conn.execute(
            """INSERT INTO traffic_totals(dimension,item_key,upload,download,first_seen,last_seen)
               VALUES(?,?,?,?,?,?)
               ON CONFLICT(dimension,item_key) DO UPDATE SET
                 upload=upload+excluded.upload, download=download+excluded.download,
                 last_seen=excluded.last_seen""",
            (dimension, key, upload, download, now, now),
        )
        self.conn.execute(
            """INSERT INTO traffic_daily(day,dimension,item_key,upload,download,first_seen,last_seen)
               VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(day,dimension,item_key) DO UPDATE SET
                 upload=upload+excluded.upload, download=download+excluded.download,
                 last_seen=excluded.last_seen""",
            (day, dimension, key, upload, download, now, now),
        )

    def _add_target_node(self, target: str, node: str, upload: int, download: int, now: float, day: str) -> None:
        self.conn.execute(
            """INSERT INTO target_nodes(target,node,upload,download,last_seen) VALUES(?,?,?,?,?)
               ON CONFLICT(target,node) DO UPDATE SET
                 upload=upload+excluded.upload, download=download+excluded.download,
                 last_seen=excluded.last_seen""",
            (target, node, upload, download, now),
        )
        self.conn.execute(
            """INSERT INTO target_nodes_daily(day,target,node,upload,download,last_seen) VALUES(?,?,?,?,?,?)
               ON CONFLICT(day,target,node) DO UPDATE SET
                 upload=upload+excluded.upload, download=download+excluded.download,
                 last_seen=excluded.last_seen""",
            (day, target, node, upload, download, now),
        )

    def process_snapshot(self, connections: list[dict[str, Any]], now: float | None = None) -> dict[str, int]:
        now = time.time() if now is None else now
        day = datetime.fromtimestamp(now).strftime("%Y-%m-%d")
        elapsed = None if self._last_rate_snapshot_at is None else max(0.001, now - self._last_rate_snapshot_at)
        current_rates: dict[tuple[str, str], list[float]] = {}
        seen: set[str] = set()
        stats = {"connections": 0, "proxy": 0, "direct": 0, "skipped": 0, "delta": 0, "delta_upload": 0, "delta_download": 0}
        session_updates: list[tuple[str, str, int, int]] = []
        session_target_updates: list[tuple[str, str, int, int]] = []

        try:
            self.conn.execute("BEGIN IMMEDIATE")
            for raw in connections:
                item = connection_details(raw)
                if item is None:
                    stats["skipped"] += 1
                    continue
                stats["connections"] += 1
                seen.add(item["id"])
                old = self.conn.execute(
                    "SELECT fingerprint,upload,download FROM active_connections WHERE connection_id=?",
                    (item["id"],),
                ).fetchone()
                same_connection = old is not None and old["fingerprint"] == item["fingerprint"]
                previous_upload = int(old["upload"]) if same_connection else None
                previous_download = int(old["download"]) if same_connection else None
                delta_upload = self._delta(item["upload"], previous_upload)
                delta_download = self._delta(item["download"], previous_download)

                self.conn.execute(
                    """INSERT INTO active_connections(connection_id,fingerprint,upload,download,last_seen,miss_count)
                       VALUES(?,?,?,?,?,0)
                       ON CONFLICT(connection_id) DO UPDATE SET
                         fingerprint=excluded.fingerprint, upload=excluded.upload,
                         download=excluded.download, last_seen=excluded.last_seen, miss_count=0""",
                    (item["id"], item["fingerprint"], item["upload"], item["download"], now),
                )

                is_proxy = bool(item["node"]) and item["node"].strip().upper() not in self.excluded
                if not is_proxy:
                    stats["direct"] += 1
                    continue
                stats["proxy"] += 1
                if delta_upload == 0 and delta_download == 0:
                    continue
                for dimension, key in (
                    ("target", item["target"]),
                    ("process", item["process"]),
                    ("node", item["node"]),
                ):
                    self._add_total(dimension, key, delta_upload, delta_download, now, day)
                    session_updates.append((dimension, key, delta_upload, delta_download))
                    if elapsed is not None:
                        slot = current_rates.setdefault((dimension, key), [0.0, 0.0])
                        slot[0] += delta_upload / elapsed
                        slot[1] += delta_download / elapsed
                self._add_target_node(item["target"], item["node"], delta_upload, delta_download, now, day)
                session_target_updates.append((item["target"], item["node"], delta_upload, delta_download))
                stats["delta_upload"] += delta_upload
                stats["delta_download"] += delta_download
                stats["delta"] += delta_upload + delta_download

            if seen:
                placeholders = ",".join("?" for _ in seen)
                self.conn.execute(
                    f"UPDATE active_connections SET miss_count=miss_count+1 WHERE connection_id NOT IN ({placeholders})",
                    tuple(seen),
                )
            else:
                self.conn.execute("UPDATE active_connections SET miss_count=miss_count+1")
            self.conn.execute("DELETE FROM active_connections WHERE miss_count>=?", (self.missing_grace_samples,))
            self.conn.commit()
            for dimension, key, upload, download in session_updates:
                slot = self.session.setdefault((dimension, key), [0, 0])
                slot[0] += upload
                slot[1] += download
            for target, node, upload, download in session_target_updates:
                slot = self.session_target_nodes.setdefault((target, node), [0, 0])
                slot[0] += upload
                slot[1] += download
            self.rates = current_rates
            self._last_rate_snapshot_at = now
        except Exception:
            self.conn.rollback()
            raise
        return stats

    def _dominant_node(self, target: str, view: str, day: str) -> str:
        if view == "session":
            candidates = [
                (values[0] + values[1], node)
                for (candidate_target, node), values in self.session_target_nodes.items()
                if candidate_target == target
            ]
            return max(candidates)[1] if candidates else "-"
        if view == "today":
            row = self.conn.execute(
                """SELECT node FROM target_nodes_daily WHERE day=? AND target=?
                   ORDER BY upload+download DESC LIMIT 1""",
                (day, target),
            ).fetchone()
        else:
            row = self.conn.execute(
                """SELECT node FROM target_nodes WHERE target=?
                   ORDER BY upload+download DESC LIMIT 1""",
                (target,),
            ).fetchone()
        return str(row["node"]) if row else "-"

    def top_items(self, dimension: str, view: str, limit: int, day: str | None = None) -> list[dict[str, Any]]:
        day = day or datetime.now().strftime("%Y-%m-%d")
        if view == "session":
            rows = [
                {"key": key, "upload": values[0], "download": values[1]}
                for (dim, key), values in self.session.items()
                if dim == dimension
            ]
            rows.sort(key=lambda x: x["upload"] + x["download"], reverse=True)
            rows = rows[:limit]
        elif view == "today":
            rows = [dict(row) for row in self.conn.execute(
                """SELECT item_key AS key,upload,download FROM traffic_daily
                   WHERE day=? AND dimension=? ORDER BY upload+download DESC LIMIT ?""",
                (day, dimension, limit),
            )]
        else:
            rows = [dict(row) for row in self.conn.execute(
                """SELECT item_key AS key,upload,download FROM traffic_totals
                   WHERE dimension=? ORDER BY upload+download DESC LIMIT ?""",
                (dimension, limit),
            )]
        for row in rows:
            row["total"] = int(row["upload"]) + int(row["download"])
            rate = self.rates.get((dimension, str(row["key"])), [0.0, 0.0])
            row["upload_rate"] = rate[0]
            row["download_rate"] = rate[1]
            if dimension == "target":
                row["node"] = self._dominant_node(str(row["key"]), view, day)
        return rows

    def total_proxy_bytes(self, view: str, day: str | None = None) -> int:
        day = day or datetime.now().strftime("%Y-%m-%d")
        if view == "session":
            return sum(v[0] + v[1] for (dim, _), v in self.session.items() if dim == "target")
        if view == "today":
            row = self.conn.execute(
                "SELECT COALESCE(SUM(upload+download),0) AS total FROM traffic_daily WHERE day=? AND dimension='target'",
                (day,),
            ).fetchone()
        else:
            row = self.conn.execute(
                "SELECT COALESCE(SUM(upload+download),0) AS total FROM traffic_totals WHERE dimension='target'"
            ).fetchone()
        return int(row["total"])


def format_bytes(value: float | int) -> str:
    number = float(max(0, value))
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if number < 1024 or unit == "PB":
            return f"{number:.0f} {unit}" if unit == "B" else f"{number:.2f} {unit}"
        number /= 1024
    return f"{number:.2f} PB"


def disable_windows_quick_edit() -> bool:
    """Prevent Windows console text selection from pausing the monitor."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        std_input_handle = -10
        enable_quick_edit = 0x0040
        enable_extended_flags = 0x0080
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(std_input_handle)
        mode = ctypes.c_uint()
        if handle in (0, -1) or not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        new_mode = (mode.value | enable_extended_flags) & ~enable_quick_edit
        return bool(kernel32.SetConsoleMode(handle, new_mode))
    except (AttributeError, OSError, ValueError):
        return False


def enter_monitor_screen() -> None:
    """Use the terminal's alternate buffer so the monitor cannot be scrolled away."""
    sys.stdout.write("\x1b[?1049h\x1b[H\x1b[2J\x1b[?25l")
    sys.stdout.flush()


def leave_monitor_screen() -> None:
    """Restore the user's normal terminal buffer and cursor."""
    sys.stdout.write("\x1b[?25h\x1b[?1049l")
    sys.stdout.flush()


def display_width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1 for char in text)


def fit(value: Any, width: int) -> str:
    text = str(value)
    used = 0
    output: list[str] = []
    truncated = False
    for char in text:
        char_width = 2 if unicodedata.east_asian_width(char) in {"W", "F"} else 1
        if used + char_width > width:
            truncated = True
            break
        output.append(char)
        used += char_width
    if truncated:
        while output and used + 1 > width:
            removed = output.pop()
            used -= 2 if unicodedata.east_asian_width(removed) in {"W", "F"} else 1
        if width > 0:
            output.append("…")
            used += 1
    return "".join(output) + " " * max(0, width - used)


def render_table(title: str, rows: list[dict[str, Any]], include_node: bool, width: int) -> list[str]:
    lines = [title]
    # Never render wider than the actual terminal: a wrapped row breaks the
    # fixed-height refresh layout and pushes the header into scrollback.
    fixed_width = 63 if include_node else 49
    name_width = max(1, min(48, width - fixed_width))
    if include_node:
        node_width = max(1, width - name_width - 62)
        lines.append(
            f"{'#':>3}  {fit('名称', name_width)} {'下载':>10} {'上传':>10} {'总计':>10} "
            f"{'下载速度':>10} {'上传速度':>10}  {fit('主要节点', node_width)}"
        )
    else:
        node_width = 0
        lines.append(
            f"{'#':>3}  {fit('名称', name_width)} {'下载':>10} {'上传':>10} {'总计':>10} "
            f"{'下载速度':>10} {'上传速度':>10}"
        )
    if not rows:
        lines.append("     暂无已累计的代理流量")
        return [fit(line, width) for line in lines]
    for index, row in enumerate(rows, 1):
        base = (
            f"{index:>3}  {fit(row['key'], name_width)} "
            f"{format_bytes(row['download']):>10} {format_bytes(row['upload']):>10} {format_bytes(row['total']):>10} "
            f"{(format_bytes(row['download_rate']) + '/s'):>10} {(format_bytes(row['upload_rate']) + '/s'):>10}"
        )
        if include_node:
            base += "  " + fit(row.get("node", "-"), node_width)
        lines.append(base)
    return [fit(line, width) for line in lines]


def render_screen(db: TrafficDatabase, config: Config, status: str, stats: dict[str, int], started: float, clear: bool) -> None:
    terminal = shutil.get_terminal_size((120, 30))
    width = max(1, min(160, terminal.columns))
    # Five status rows, three two-line tables, two separators and one footer.
    # The remaining rows are the only ones available to data rows.
    available_rows = max(3, terminal.lines - 14)
    target_limit = min(config.top, max(5, available_rows // 2))
    remaining_rows = max(4, available_rows - target_limit)
    process_limit = min(config.top, max(2, remaining_rows // 2))
    node_limit = min(config.top, max(2, remaining_rows - process_limit))
    labels = {"all": "历史累计", "today": "今日累计", "session": "本次运行"}
    session_total = db.total_proxy_bytes("session")
    selected_total = db.total_proxy_bytes(config.view)
    lines = [
        f"Mihomo 代理流量监控 v{APP_VERSION}  |  {datetime.now():%Y-%m-%d %H:%M:%S}",
        f"状态：{status}",
        (
            f"当前连接：{stats.get('connections', 0)}  代理：{stats.get('proxy', 0)}  "
            f"DIRECT/排除：{stats.get('direct', 0)}  |  "
            f"本次运行：{format_bytes(session_total)}  {labels[config.view]}：{format_bytes(selected_total)}"
        ),
        f"Controller：{config.controller}  |  数据库：{db.path}",
        "=" * width,
    ]
    lines += render_table(
        f"目标域名 / IP 排行（{labels[config.view]}）",
        db.top_items("target", config.view, target_limit), True, width,
    )
    lines += ["", *render_table("进程排行", db.top_items("process", config.view, process_limit), False, width)]
    lines += ["", *render_table("代理节点排行", db.top_items("node", config.view, node_limit), False, width)]
    lines += ["", f"运行时长：{int(time.monotonic() - started)} 秒  |  Ctrl+C 安全退出"]
    if clear:
        # Keep the monitor anchored in the terminal instead of growing the
        # scrollback buffer on every refresh.
        sys.stdout.write("\x1b[H\x1b[J")
    # A long controller path or an unusually small terminal must not cause
    # soft wrapping either; wrapping changes the number of occupied rows.
    output = "\n".join(fit(line, width) for line in lines)
    # Do not append a newline in interactive mode.  When the layout exactly
    # fills the viewport, that newline would scroll the whole screen by one
    # row and hide the top status lines.
    sys.stdout.write(output if clear else output + "\n")
    sys.stdout.flush()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="监控 Mihomo / Clash Verge Rev 的累计代理流量")
    parser.add_argument("--config", default=None, help="JSON 配置文件路径（默认使用程序目录的 config.json）")
    parser.add_argument("--controller", help="external-controller 地址，例如 127.0.0.1:9090")
    parser.add_argument("--secret", help="external-controller secret；空字符串表示无 secret")
    parser.add_argument("--database", help="SQLite 数据库路径")
    parser.add_argument("--interval", type=float, help="采样间隔（秒）")
    parser.add_argument("--refresh", type=float, help="屏幕刷新间隔（秒）")
    parser.add_argument("--top", type=int, help="排行榜条数")
    parser.add_argument(
        "--view", choices=("all", "today", "session", "clear"),
        help="all=历史、today=今日、session=本次、clear=清空旧记录后开始新的历史统计",
    )
    parser.add_argument("--once", action="store_true", help="只采样一次并输出，适合测试连接")
    parser.add_argument("--version", action="version", version=APP_VERSION)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    script_dir = Path(__file__).resolve().parent
    config_path = Path(args.config).resolve() if args.config else script_dir / "config.json"
    if args.config and not config_path.exists():
        print(f"配置错误：指定的配置文件不存在：{config_path}", file=sys.stderr)
        return 2
    try:
        config = apply_cli_overrides(load_config(config_path), args)
    except (ValueError, OSError) as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return 2

    db = TrafficDatabase(config.database, config.excluded_outbounds, config.missing_grace_samples)
    if config.view == "clear":
        db.clear_data()
        config.view = "all"
    client = MihomoClient(config.controller, config.secret, config.request_timeout)
    stats: dict[str, int] = {}
    status = "正在连接 Mihomo…"
    started = time.monotonic()
    next_render = 0.0
    failures = 0
    clear = sys.stdout.isatty()
    if os.name == "nt" and clear:
        os.system("")  # Enable ANSI handling in modern Windows terminals.
        if config.disable_quick_edit:
            disable_windows_quick_edit()
    if clear:
        enter_monitor_screen()

    exit_message = ""
    try:
        while True:
            try:
                connections = client.fetch_connections()
                stats = db.process_snapshot(connections)
                status = f"已连接；本轮新增 {format_bytes(stats['delta'])}"
                failures = 0
            except RuntimeError as exc:
                failures += 1
                status = str(exc)

            now = time.monotonic()
            if now >= next_render or args.once or failures:
                render_screen(db, config, status, stats, started, clear)
                next_render = now + config.screen_refresh
            if args.once:
                return 0 if failures == 0 else 1

            delay = config.sample_interval
            if failures:
                delay = min(config.retry_max, config.sample_interval * (2 ** min(failures - 1, 8)))
            time.sleep(delay)
    except KeyboardInterrupt:
        if clear:
            exit_message = "已安全退出，历史累计数据已保存。"
        return 0
    finally:
        if clear:
            leave_monitor_screen()
        db.close()
        if exit_message:
            print(exit_message)


if __name__ == "__main__":
    raise SystemExit(main())
