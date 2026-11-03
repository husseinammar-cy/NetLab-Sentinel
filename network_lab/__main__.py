import argparse
import ipaddress
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CONFIG = ROOT / "config" / "network.json"


def run(command, check=True):
    result = subprocess.run(
        command,
        text=True,
        capture_output=True
    )

    if result.stdout:
        print(result.stdout, end="")

    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)

    if check and result.returncode != 0:
        raise RuntimeError(
            f"Command failed: {' '.join(command)}"
        )

    return result


def load_config():
    with CONFIG.open(encoding="utf-8") as file:
        config = json.load(file)

    bridge = config["bridge"]
    subnet = ipaddress.ip_network(config["subnet"], strict=True)
    hosts = config["hosts"]

    if not bridge.startswith("nls-"):
        raise ValueError("Bridge name must start with nls-")

    if len(hosts) != 4:
        raise ValueError("The lab must contain exactly 4 hosts")

    names = set()
    addresses = set()

    for host in hosts:
        name = host["name"]
        address = ipaddress.ip_interface(host["ip"])

        if not name.startswith("nls-host"):
            raise ValueError(f"Unsafe namespace name: {name}")

        if name in names:
            raise ValueError(f"Duplicate namespace: {name}")

        if address.ip not in subnet:
            raise ValueError(f"{address.ip} is outside {subnet}")

        if address.ip in addresses:
            raise ValueError(f"Duplicate IP address: {address.ip}")

        names.add(name)
        addresses.add(address.ip)

    bridge_ip = config.get("bridge_ip")
    if bridge_ip:
        gw = ipaddress.ip_interface(bridge_ip)
        if gw.ip not in subnet:
            raise ValueError(f"{gw.ip} is outside {subnet}")
        if gw.ip in addresses:
            raise ValueError(f"Bridge IP conflicts with a host: {gw.ip}")

    return config


def namespace_exists(name):
    result = subprocess.run(
        ["ip", "netns", "list"],
        text=True,
        capture_output=True,
        check=True
    )
    return any(
        line.split()[0] == name
        for line in result.stdout.splitlines()
        if line.split()
    )


def link_exists(name):
    result = subprocess.run(
        ["ip", "-o", "link", "show", "dev", name],
        text=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )
    return result.returncode == 0


def require_root():
    if shutil.which("ip") is None:
        raise RuntimeError("The ip command was not found")

    if hasattr(__import__("os"), "geteuid"):
        if __import__("os").geteuid() != 0:
            raise RuntimeError("Run this command with sudo")


def status():
    config = load_config()

    print(f"\nBridge: {config['bridge']}")
    print(f"Bridge exists: {link_exists(config['bridge'])}")

    result = subprocess.run(
        ["ip", "netns", "list"],
        text=True,
        capture_output=True,
        check=True
    )

    existing = {
        line.split()[0]
        for line in result.stdout.splitlines()
        if line.split()
    }

    for host in config["hosts"]:
        name = host["name"]
        exists = name in existing

        print(f"\n{name}: namespace exists = {exists}")

        if exists:
            run(
                ["ip", "-n", name, "-br", "addr"],
                check=False
            )


def up():
    config = load_config()
    bridge = config["bridge"]

    # Refuse to take over an existing bridge.
    if link_exists(bridge):
        raise RuntimeError(
            f"{bridge} already exists. Inspect it before proceeding."
        )

    existing_namespaces = [
        host["name"]
        for host in config["hosts"]
        if namespace_exists(host["name"])
    ]

    if existing_namespaces:
        raise RuntimeError(
            "Some project namespaces already exist: "
            + ", ".join(existing_namespaces)
            + ". Inspect the lab before continuing."
        )

    created_namespaces = []
    created_links = []
    bridge_created = False

    try:
        run(["ip", "link", "add", bridge, "type", "bridge"])
        bridge_created = True
        run(["ip", "link", "set", bridge, "up"])

        if config.get("bridge_ip"):
            run(["ip", "addr", "add", config["bridge_ip"], "dev", bridge])

        for index, host in enumerate(config["hosts"], start=1):
            namespace = host["name"]
            host_ip = host["ip"]
            host_veth = f"nls-v{index}h"
            bridge_veth = f"nls-v{index}b"

            run(["ip", "netns", "add", namespace])
            created_namespaces.append(namespace)

            run([
                "ip", "link", "add", host_veth,
                "type", "veth",
                "peer", "name", bridge_veth
            ])
            created_links.extend([host_veth, bridge_veth])

            run(["ip", "link", "set", host_veth, "netns", namespace])
            run(["ip", "link", "set", bridge_veth, "master", bridge])
            run(["ip", "link", "set", bridge_veth, "up"])

            run(["ip", "-n", namespace, "link", "set", "lo", "up"])
            run([
                "ip", "-n", namespace,
                "addr", "add", host_ip, "dev", host_veth
            ])
            run([
                "ip", "-n", namespace,
                "link", "set", host_veth, "up"
            ])

        print("\nNetwork lab created successfully.")

    except Exception:
        print(
            "\nSetup failed. Attempting to roll back resources "
            "created by this run.",
            file=sys.stderr
        )

        for namespace in reversed(created_namespaces):
            run(["ip", "netns", "del", namespace], check=False)

        for link in created_links:
            if link_exists(link):
                run(["ip", "link", "del", link], check=False)

        if bridge_created and link_exists(bridge):
            run(["ip", "link", "del", bridge], check=False)

        raise


def test():
    config = load_config()
    failures = 0

    for source in config["hosts"]:
        for target in config["hosts"]:
            if source["name"] == target["name"]:
                continue

            target_ip = target["ip"].split("/")[0]

            print(
                f"\n{source['name']} -> "
                f"{target['name']} ({target_ip})"
            )

            result = run([
                "ip", "netns", "exec", source["name"],
                "ping", "-c", "1", "-W", "2", target_ip
            ], check=False)

            if result.returncode != 0:
                failures += 1

    print(f"\nFailed connectivity tests: {failures}")

    if failures:
        raise RuntimeError("Some connectivity tests failed")

    print("All connectivity tests passed.")


def down():
    config = load_config()

    # Delete only the explicitly named project namespaces.
    for host in config["hosts"]:
        name = host["name"]

        if namespace_exists(name):
            run(["ip", "netns", "del", name])

    # Remove only the expected project bridge.
    bridge = config["bridge"]

    if link_exists(bridge):
        run(["ip", "link", "del", bridge])

    print("Project network resources removed.")


def main():
    parser = argparse.ArgumentParser(
        description="NetLab Sentinel network lab manager"
    )

    parser.add_argument(
        "action",
        choices=["status", "up", "test", "down"]
    )

    args = parser.parse_args()
    require_root()

    try:
        if args.action == "status":
            status()
        elif args.action == "up":
            up()
        elif args.action == "test":
            test()
        elif args.action == "down":
            down()

    except (RuntimeError, ValueError, OSError, KeyError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
