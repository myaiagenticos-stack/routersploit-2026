"""Command-line interface for RouterSploit (2026 upgrade).

Subcommands::

    routersploit list [--category X] [--json]
    routersploit info <module> [--json]
    routersploit check <module> --target IP [--port N]
                       [--set KEY=VALUE ...] [--json]
    routersploit fingerprint --target IP [--json]
    routersploit scan --target IP [--report out.html] [--save] [--json]
    routersploit targets [list | show <target>]
    routersploit mcp            # MCP server over stdio (check/info only)
    routersploit interactive    # classic interpreter (also the default
                                # when no subcommand is given)

Only ``check()`` is exposed for active probing; there is deliberately
no ``run``/exploit subcommand here.  With ``--json`` stdout contains
exactly one JSON document (module output is captured by the agent API),
so the output is always machine-parseable.

Exit codes: 0 = success / check completed, 1 = check could not verify
the target (``vulnerable: null``), 2 = usage, policy or lookup error.
"""

import argparse
import json
import sys

from routersploit import agent_api

__all__ = ["main", "build_parser"]


def build_parser():
    parser = argparse.ArgumentParser(
        prog="routersploit",
        description="RouterSploit agent CLI (list / info / check / mcp / interactive). "
        "check() only -- no exploit execution.",
    )
    sub = parser.add_subparsers(dest="command")

    p_list = sub.add_parser("list", help="list modules")
    p_list.add_argument("--category", default=None,
                        help="only this category (exploits, creds, scanners, ...)")
    p_list.add_argument("--json", action="store_true", help="JSON output")

    p_info = sub.add_parser("info", help="show module metadata and options")
    p_info.add_argument("module", help="e.g. exploits/routers/dlink/some_module")
    p_info.add_argument("--json", action="store_true", help="JSON output")

    p_check = sub.add_parser("check", help="run the module's check() against a target")
    p_check.add_argument("module", help="e.g. exploits/routers/dlink/some_module")
    p_check.add_argument("--target", required=True,
                         help="target IP or hostname (public targets need "
                         "ROUTERSPLOIT_ALLOW_PUBLIC=1)")
    p_check.add_argument("--port", type=int, default=None, help="target port")
    p_check.add_argument("--set", dest="set_options", action="append", default=[],
                         metavar="KEY=VALUE", help="set a module option (repeatable)")
    p_check.add_argument("--json", action="store_true", help="JSON output")

    p_fp = sub.add_parser("fingerprint", help="identify vendor/model/firmware/services")
    p_fp.add_argument("--target", required=True, help="target IP or hostname")
    p_fp.add_argument("--timeout", type=float, default=3.0, help="per-probe timeout s")
    p_fp.add_argument("--port", type=int, default=None, help="HTTP port (default 80/443/8080/8443)")
    p_fp.add_argument("--snmp", action="store_true", help="also query SNMP sysDescr")
    p_fp.add_argument("--json", action="store_true", help="JSON output")

    p_scan = sub.add_parser("scan", help="fingerprint + smart check-only scan")
    p_scan.add_argument("--target", required=True, help="target IP or hostname")
    p_scan.add_argument("--timeout", type=float, default=120.0,
                        help="overall scan budget s (default 120)")
    p_scan.add_argument("--port", type=int, default=None, help="HTTP port for fingerprinting")
    p_scan.add_argument("--max-modules", type=int, default=40)
    p_scan.add_argument("--report", default=None, help="write .html/.json report here")
    p_scan.add_argument("--save", action="store_true",
                        help="save target+fingerprint+findings to workspace")
    p_scan.add_argument("--json", action="store_true", help="JSON output")

    p_targets = sub.add_parser("targets", help="saved target workspace")
    p_targets.add_argument("action", nargs="?", default="list",
                           choices=["list", "show", "delete"])
    p_targets.add_argument("target", nargs="?", default=None)
    p_targets.add_argument("--json", action="store_true", help="JSON output")

    sub.add_parser("mcp", help="start the MCP server on stdio (check/info only)")
    sub.add_parser("interactive", help="start the classic RouterSploit interpreter")
    return parser


def _emit(payload, as_json, human_lines=None):
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=False))
    elif human_lines is not None:
        for line in human_lines:
            print(line)


def _fail(message, as_json):
    if as_json:
        print(json.dumps({"error": str(message)}, indent=2))
    else:
        print("error: %s" % (message,), file=sys.stderr)
    return 2


def _parse_set_options(pairs):
    options = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise ValueError("invalid --set value %r (expected KEY=VALUE)" % (pair,))
        options[key.strip()] = value
    return options


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "interactive":
        from routersploit.interpreter import RoutersploitInterpreter

        RoutersploitInterpreter().start()
        return 0

    if args.command == "mcp":
        from routersploit.mcp_server import serve

        return serve()

    as_json = bool(getattr(args, "json", False))
    try:
        if args.command == "list":
            modules = agent_api.list_modules(category=args.category)
            _emit(
                {"count": len(modules), "modules": modules},
                as_json,
                human_lines=[m["name"] for m in modules],
            )
            return 0

        if args.command == "info":
            info = agent_api.module_info(args.module)
            lines = [
                "Name:        %s" % info["name"],
                "Title:       %s" % info["title"],
                "Description: %s" % info["description"],
                "Authors:     %s" % ", ".join(info["authors"]),
                "References:  %s" % ", ".join(info["references"]),
                "Devices:     %s" % ", ".join(info["devices"]),
                "Options:",
            ]
            for opt in info["options"]:
                lines.append(
                    "  %-16s %-24s %s" % (opt["name"], opt["default"], opt["description"])
                )
            _emit(info, as_json, human_lines=lines)
            return 0

        if args.command == "check":
            result = agent_api.run_check(
                args.module,
                target=args.target,
                port=args.port,
                options=_parse_set_options(args.set_options),
            )
            if result.get("output"):
                print(result["output"], file=sys.stderr)
            if result["vulnerable"] is True:
                verdict = "vulnerable"
            elif result["vulnerable"] is False:
                verdict = "not vulnerable"
            else:
                verdict = "could not be verified"
            lines = [
                "%s @ %s:%s -> %s"
                % (result["module"], result["target"], result["port"], verdict)
            ]
            if result["error"]:
                lines.append("error: %s" % result["error"])
            _emit(result, as_json, human_lines=lines)
            return 0 if result["vulnerable"] is not None else 1

        if args.command == "fingerprint":
            from routersploit.core.fingerprint import fingerprint_target

            kw = {"http_ports": (args.port,)} if args.port else {}
            fp = fingerprint_target(args.target, timeout=args.timeout,
                                    do_snmp=args.snmp, **kw)
            lines = [
                "Target:     %s" % fp.get("target"),
                "Vendor:     %s" % fp.get("vendor"),
                "Model:      %s" % fp.get("model"),
                "Firmware:   %s" % fp.get("firmware"),
                "Confidence: %s" % fp.get("confidence"),
                "Services:   %s" % ", ".join(
                    "%s/%s" % (s.get("port"), s.get("protocol"))
                    for s in fp.get("services") or []),
            ]
            _emit(fp, as_json, human_lines=lines)
            return 0

        if args.command == "scan":
            from routersploit.core.smartscan import scan_target

            fp = None
            if args.port:
                from routersploit.core.fingerprint import fingerprint_target

                fp = fingerprint_target(args.target, timeout=3.0,
                                        http_ports=(args.port,))
            result = scan_target(args.target, timeout=args.timeout,
                                 max_modules=args.max_modules, fingerprint=fp)
            if args.report:
                from routersploit.core.reporting import write_report

                result["report"] = str(write_report(result, args.report))
            if args.save:
                from routersploit.core.workspace import TargetWorkspace

                TargetWorkspace().save_target(
                    args.target, fingerprint=result.get("fingerprint"),
                    findings=result.get("findings"))
                result["saved"] = True
            fp = result.get("fingerprint") or {}
            lines = [
                "Target: %s  Vendor: %s  Model: %s  Firmware: %s"
                % (result.get("target"), fp.get("vendor"), fp.get("model"),
                   fp.get("firmware")),
                "Selected %d modules, %d findings, %d errors (%.1fs)"
                % (len(result.get("selected") or []),
                   len(result.get("findings") or []),
                   len(result.get("errors") or []),
                   result.get("duration_s") or 0),
            ]
            for f in result.get("findings") or []:
                if f.get("vulnerable") is True:
                    lines.append("  [%s %.2f] %s" % (
                        f.get("confidence"), f.get("score") or 0, f.get("module")))
            if result.get("report"):
                lines.append("Report: %s" % result["report"])
            _emit(result, as_json, human_lines=lines)
            return 0

        if args.command == "targets":
            from routersploit.core.workspace import TargetWorkspace

            ws = TargetWorkspace()
            if args.action == "list":
                items = ws.list_targets()
                _emit({"count": len(items), "targets": items}, as_json,
                      human_lines=["%s  %s %s  findings=%s" % (
                          t["target"], t.get("vendor"), t.get("model"),
                          t.get("findings_count")) for t in items])
                return 0
            if not args.target:
                return _fail("targets %s needs a target" % args.action, as_json)
            if args.action == "delete":
                ok = ws.delete_target(args.target)
                _emit({"target": args.target, "deleted": ok}, as_json,
                      human_lines=["deleted=%s" % ok])
                return 0 if ok else 1
            record = ws.show_target(args.target)
            if record is None:
                return _fail("target not in workspace: %s" % args.target, as_json)
            _emit(record, as_json, human_lines=[json.dumps(record, indent=2)])
            return 0

    except (ValueError, LookupError) as err:  # includes PolicyError
        return _fail(err, as_json)

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
