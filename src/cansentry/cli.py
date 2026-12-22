import argparse
from collections.abc import Sequence

from cansentry.road import load_capture
from cansentry.stats import summarize


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="cansentry")
    commands = parser.add_subparsers(dest="command", required=True)

    stats = commands.add_parser("stats", help="frame counts and timing per CAN ID")
    stats.add_argument("logs", nargs="+", help="ROAD .log files")
    stats.add_argument("--top", type=int, metavar="N", help="only show the N busiest IDs")

    args = parser.parse_args(argv)
    if args.command == "stats":
        try:
            print("\n\n".join(summarize(load_capture(log), args.top) for log in args.logs))
        except (OSError, ValueError) as err:
            parser.exit(1, f"cansentry: {err}\n")
