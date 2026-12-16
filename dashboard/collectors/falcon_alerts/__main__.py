"""CLI 진입점.

실행:
  python -m collectors.falcon_alerts --fixtures <dir> --once   # 키 없이 가짜 응답으로 끝까지
  python -m collectors.falcon_alerts --once                    # 실제 API 1주기(키 필요)
  python -m collectors.falcon_alerts                           # 상주 루프(키 필요)

키가 없고 fixtures도 아니면 조용히 유휴 종료한다(서비스 비활성과 동일).
단 --field-paths 점검 모드는 예외: 키가 없거나 조회에 실패하면 유휴 종료가 아니라
오류 메시지와 rc≠0으로 끝낸다(점검의 목적이 키 유효성·응답 구조 확인이므로).
"""
from __future__ import annotations

import argparse
import logging
import sys

from . import checkpoint as checkpoint_mod
from .collector import Collector, JsonLineWriter
from .config import ConfigError, load_config
from .logfmt import SyslogPrefixFormatter, stream_is_journal
from .masking import RedactingFilter
from .transport import FixtureTransport, HttpTransport


LOG_FORMAT = "%(asctime)s %(levelname)s %(name)s: %(message)s"


def _setup_logging(verbose: bool, journal: bool | None = None) -> None:
    """journal=None이면 표준 오류가 journal인지 스스로 판단한다(서비스 실행 = 등급 표시, 터미널 = 없음)."""
    handler = logging.StreamHandler()
    handler.addFilter(RedactingFilter())  # 모든 로그에서 토큰·시크릿 가림
    if journal is None:
        journal = stream_is_journal(handler.stream)
    # 줄 내용은 그대로 두고, journal일 때만 앞에 syslog 등급 <N>을 붙인다(journald가 읽고 지운다).
    handler.setFormatter(SyslogPrefixFormatter(LOG_FORMAT) if journal else logging.Formatter(LOG_FORMAT))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.DEBUG if verbose else logging.INFO)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="collectors.falcon_alerts", description="FIVE_EYES MDR Falcon Alerts 수집기")
    parser.add_argument("--fixtures", metavar="DIR", help="가짜 응답 디렉터리로 끝까지 시험(키 불필요)")
    parser.add_argument("--once", action="store_true", help="한 주기만 실행하고 종료")
    parser.add_argument("--field-paths", action="store_true",
                        help="점검 모드: 응답의 필드 경로만 값 없이 출력(N5 첫 실행용). 적재·체크포인트 없음")
    parser.add_argument("--output", help="적재 파일 경로 재정의")
    parser.add_argument("--checkpoint", help="체크포인트 경로 재정의")
    parser.add_argument("--interval", type=int, help="주기(초) 재정의")
    parser.add_argument("--no-fsync", action="store_true", help="적재 시 fsync 생략(시험용)")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    _setup_logging(args.verbose)
    log = logging.getLogger("fiveeyes.mdr")

    try:
        overrides = {}
        if args.output:
            overrides["output_path"] = args.output
        if args.checkpoint:
            overrides["checkpoint_path"] = args.checkpoint
        if args.interval:
            overrides["poll_interval"] = args.interval
        cfg = load_config(**overrides)
    except ConfigError as exc:
        log.error("설정 오류: %s", exc)
        return 2

    # 점검 모드(--field-paths): 적재·체크포인트 없이 응답의 필드 경로만 출력.
    # 키 없으면 '조용한 유휴 종료'가 아니라 오류+rc≠0 — 점검은 키 유효성 확인이 목적.
    if args.field_paths:
        if args.fixtures:
            transport = FixtureTransport(args.fixtures)
            log.info("fixtures 모드(field-paths): %s", args.fixtures)
        elif not cfg.has_credentials():
            log.error("--field-paths에는 Falcon 자격증명이 필요합니다(키 없음) — 점검 중단")
            return 2
        else:
            transport = HttpTransport(cfg)
        collector = Collector(cfg, transport, writer=None)  # writer 없이 → 적재·체크포인트 없음
        try:
            paths = collector.sample_field_paths()
        except Exception as exc:  # 조회·인증·파싱 어떤 실패든 조용히 넘기지 않는다
            log.error("--field-paths 점검 실패(%s): %s", type(exc).__name__, exc)
            return 1
        for path in paths:
            print(path)
        return 0

    if args.fixtures:
        transport = FixtureTransport(args.fixtures)
        log.info("fixtures 모드: %s", args.fixtures)
    else:
        if not cfg.has_credentials():
            log.info("Falcon 자격증명이 없어 수집기를 유휴 종료합니다(키 수령 전 정상).")
            return 0
        transport = HttpTransport(cfg)

    writer = JsonLineWriter(cfg.output_path, fsync=not args.no_fsync)
    collector = Collector(cfg, transport, writer)

    if args.once:
        cp = checkpoint_mod.load(cfg.checkpoint_path)
        collector.run_once(cp)
    else:
        collector.run_loop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
