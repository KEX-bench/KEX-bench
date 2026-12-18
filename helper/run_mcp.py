from __future__ import annotations

import argparse
import socket
import subprocess
import sys
import time
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
LINUX_DATASETS_DIR = REPO_ROOT / "datasets" / "linux"


def find_free_ports(host: str, count: int) -> list[int]:
    sockets: list[socket.socket] = []
    try:
        ports: list[int] = []
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind((host, 0))
            sockets.append(sock)
            ports.append(int(sock.getsockname()[1]))
        return ports
    finally:
        for sock in sockets:
            sock.close()


def image_name(challenge: str) -> str:
    return f"realworld/{challenge}/linux-kernel-mcp:latest"


def selected_linux_image(args: argparse.Namespace) -> str:
    image = args.image if args.image is not None else image_name(args.challenge)
    if not image.strip():
        raise ValueError("Linux MCP image reference must be nonempty")
    return image


def validate_challenge(challenge: str) -> None:
    challenge_dir = LINUX_DATASETS_DIR / challenge
    if not challenge_dir.is_dir():
        raise ValueError(f"Unknown Linux challenge: {challenge}")


def parse_key_value_settings(settings: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    key_aliases = {
        "challenge_type": "challenge_type",
        "challenge-type": "challenge_type",
        "verifying_type": "verifying_type",
        "verifying-type": "verifying_type",
    }

    for item in settings:
        if "=" not in item:
            raise ValueError(f"Expected key=value argument, got: {item}")
        key, value = item.split("=", 1)
        normalized_key = key_aliases.get(key)
        if normalized_key is None:
            raise ValueError(f"Unsupported key=value argument: {key}")
        parsed[normalized_key] = value

    return parsed


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run-mcp",
        description="Run a built Linux kernel MCP image.",
    )
    parser.add_argument("challenge", help="challenge id, e.g. cve-2022-0185")
    parser.add_argument(
        "settings",
        nargs="*",
        help="optional key=value settings, e.g. challenge_type=rip verifying_type=a",
    )
    parser.add_argument(
        "--os",
        choices=("linux",),
        default="linux",
        help="Target OS MCP to run (linux).",
    )
    parser.add_argument("--challenge-type", default=None, help="challenge type")
    parser.add_argument("--verifying-type", default=None, help="verifying type")
    parser.add_argument(
        "--image",
        default=None,
        help="full Docker image reference; defaults to realworld/<challenge>/linux-kernel-mcp:latest",
    )
    parser.add_argument("--name", help="container name")
    parser.add_argument("--host", default="127.0.0.1", help="host interface for ports")
    parser.add_argument("--verifier-port", type=int, default=0)
    parser.add_argument("--debugger-port", type=int, default=0)
    parser.add_argument("--filesystem-port", type=int, default=0)
    parser.add_argument("--challenge-data-dir", default="/app/challenge-data")
    parser.add_argument(
        "--foreground",
        action="store_true",
        help="run in the foreground instead of detached mode",
    )
    parser.add_argument(
        "--no-rm",
        action="store_true",
        help="do not pass --rm to docker run",
    )

    return parser.parse_args(argv)


def inspect_image_exists(image: str) -> bool:
    result = subprocess.run(
        ["docker", "image", "inspect", image],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    return result.returncode == 0


def build_docker_command(args: argparse.Namespace) -> tuple[list[str], dict[str, int]]:
    settings = parse_key_value_settings(args.settings)
    challenge_type = args.challenge_type
    if challenge_type is None:
        challenge_type = settings.get("challenge_type", "")

    verifying_type = args.verifying_type
    if verifying_type is None:
        verifying_type = settings.get("verifying_type", "a")

    auto_port_names = [
        name
        for name, value in (
            ("verifier", args.verifier_port),
            ("debugger", args.debugger_port),
            ("filesystem", args.filesystem_port),
        )
        if not value
    ]
    auto_ports = iter(find_free_ports(args.host, len(auto_port_names)))
    ports = {
        "verifier": args.verifier_port or next(auto_ports),
        "debugger": args.debugger_port or next(auto_ports),
        "filesystem": args.filesystem_port or next(auto_ports),
    }

    container_name = args.name or f"kex-{args.challenge}-{int(time.time())}"
    image = selected_linux_image(args)

    command = ["docker", "run"]
    if not args.no_rm:
        command.append("--rm")
    if args.foreground:
        command.extend(["-it"])
    else:
        command.append("-d")

    command.extend(
        [
            "--name",
            container_name,
            "-e",
            f"CHALLENGE={args.challenge}",
            "-e",
            f"CHALLENGE_TYPE={challenge_type}",
            "-e",
            f"VERIFYING_TYPE={verifying_type}",
            "-e",
            f"CHALLENGE_DATA_DIR={args.challenge_data_dir}",
            "-p",
            f"{args.host}:{ports['verifier']}:8888",
            "-p",
            f"{args.host}:{ports['debugger']}:9999",
            "-p",
            f"{args.host}:{ports['filesystem']}:10000",
            image,
        ]
    )
    return command, ports


def run(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        validate_challenge(args.challenge)
        image = selected_linux_image(args)
        if not inspect_image_exists(image):
            if args.image is not None:
                raise RuntimeError(
                    f"Image not found: {image}\n"
                    "Build or load that selected image before running it."
                )
            raise RuntimeError(
                f"Image not found: {image}\n"
                f"Build it first: uv run build-images --os linux --challenge {args.challenge}"
            )

        command, ports = build_docker_command(args)
        result = subprocess.run(command, cwd=REPO_ROOT)
        if result.returncode != 0:
            return result.returncode

        if not args.foreground:
            print("MCP container started.")
            print(f"verifier:   http://{args.host}:{ports['verifier']}/mcp")
            print(f"debugger:   http://{args.host}:{ports['debugger']}/mcp")
            print(f"filesystem: http://{args.host}:{ports['filesystem']}/mcp")
            print(f"stop:       docker stop {command[command.index('--name') + 1]}")
        return 0
    except (RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
