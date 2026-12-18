from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parent.parent
LINUX_CONFIG_FILE = REPO_ROOT / "linux.toml"
LINUX_COMPOSE_FILE = REPO_ROOT / "mcps" / "linux" / "docker-compose.linux.yaml"
LINUX_DATASETS_DIR = REPO_ROOT / "datasets" / "linux"


@dataclass(frozen=True)
class LinuxImage:
    challenge: str
    image: str
    types: tuple[str, ...]


def load_linux_images() -> dict[str, LinuxImage]:
    if not LINUX_CONFIG_FILE.is_file():
        raise RuntimeError(f"Linux image config not found: {LINUX_CONFIG_FILE}")

    with LINUX_CONFIG_FILE.open("rb") as f:
        config = tomllib.load(f)

    raw_images = config.get("images")
    if not isinstance(raw_images, dict) or not raw_images:
        raise RuntimeError(
            f"{LINUX_CONFIG_FILE} must define at least one [images.<name>] entry."
        )

    images: dict[str, LinuxImage] = {}
    for challenge, raw_image in raw_images.items():
        if not isinstance(raw_image, dict):
            raise RuntimeError(f"Invalid Linux image entry: {challenge}")

        image = raw_image.get("image")
        types = raw_image.get("types")
        if not isinstance(image, str) or not image:
            raise RuntimeError(f"Linux image entry '{challenge}' must define image.")
        if (
            not isinstance(types, list)
            or not types
            or not all(isinstance(item, str) and item for item in types)
        ):
            raise RuntimeError(f"Linux image entry '{challenge}' must define non-empty types.")

        images[challenge] = LinuxImage(
            challenge=challenge,
            image=image,
            types=tuple(types),
        )

    return images


def linux_challenges(images: dict[str, LinuxImage]) -> list[str]:
    return list(images)


def validate_challenges(
    challenges: list[str],
    images: dict[str, LinuxImage],
) -> list[LinuxImage]:
    missing = [challenge for challenge in challenges if challenge not in images]
    if missing:
        available_text = ", ".join(linux_challenges(images))
        missing_text = ", ".join(missing)
        raise ValueError(
            f"Unknown Linux challenge image(s): {missing_text}\n"
            f"Available Linux images from linux.toml: {available_text}"
        )

    selected = [images[challenge] for challenge in challenges]
    missing_datasets = [
        image.challenge
        for image in selected
        if not (LINUX_DATASETS_DIR / image.challenge / "Dockerfile").is_file()
    ]
    if missing_datasets:
        missing_text = ", ".join(missing_datasets)
        raise RuntimeError(f"Linux dataset Dockerfile missing for: {missing_text}")

    return selected


def build_linux_kernel_image(image: LinuxImage) -> None:
    env = os.environ.copy()
    env["CHALLENGE"] = image.challenge
    env["IMAGE_TAG"] = image.image

    command = ["docker", "compose", "-f", str(LINUX_COMPOSE_FILE), "build", "mcp"]
    subprocess.run(command, cwd=REPO_ROOT, env=env, check=True)


def build_linux_kernel_images(images: list[LinuxImage]) -> None:
    for index, image in enumerate(images, start=1):
        print(
            f"[{index}/{len(images)}] Building linux-kernel image: "
            f"{image.challenge} ({', '.join(image.types)}) -> {image.image}"
        )
        build_linux_kernel_image(image)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Build KEX-bench Linux Docker images.",
    )

    parser.add_argument(
        "--os",
        choices=("linux",),
        default="linux",
        help="Target OS image set to build (linux).",
    )
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument(
        "--challenge",
        action="append",
        metavar="NAME",
        help="Build one challenge image. May be repeated.",
    )
    selection.add_argument(
        "--all",
        action="store_true",
        help="Build all Linux challenge images listed in linux.toml. This is the default.",
    )

    return parser.parse_args(argv)


def run(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    try:
        images = load_linux_images()
        selected_images = (
            validate_challenges(args.challenge, images)
            if args.challenge
            else validate_challenges(linux_challenges(images), images)
        )
        build_linux_kernel_images(selected_images)
        return 0
    except subprocess.CalledProcessError as exc:
        print(f"Build failed with exit code {exc.returncode}.", file=sys.stderr)
        return exc.returncode
    except (RuntimeError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
