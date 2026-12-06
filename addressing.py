"""IPv4 subnet planning helpers for practical work 11."""
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
from itertools import combinations

PRIVATE_BLOCKS = tuple(map(IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def prefix_for(required):
    if type(required) is not int or required < 1:
        raise ValueError("INVALID_REQUIREMENT")
    for prefix in range(30, -1, -1):
        if (1 << (32 - prefix)) - 2 >= required:
            return prefix
    raise ValueError("ADDRESS_SPACE_EXCEEDED")


def _root(parent):
    try:
        root = IPv4Network(parent, strict=True)
    except (ValueError, TypeError) as exc:
        raise ValueError("INVALID_PARENT") from exc
    if not any(root.subnet_of(block) for block in PRIVATE_BLOCKS):
        raise ValueError("PARENT_OUTSIDE_RFC1918")
    return root


def build_plan(parent, demands, growth_percent=25, method="vlsm"):
    root = _root(parent)
    if method not in {"vlsm", "flsm"}:
        raise ValueError("UNKNOWN_METHOD")
    if type(growth_percent) is not int or growth_percent < 0:
        raise ValueError("INVALID_GROWTH")
    if not hasattr(demands, "items") or not demands:
        raise ValueError("EMPTY_DEMANDS")
    requests = []
    for name, devices in demands.items():
        if not isinstance(name, str) or not name:
            raise ValueError("INVALID_SEGMENT")
        if type(devices) is not int or devices < 1:
            raise ValueError("INVALID_DEVICE_COUNT")
        reserve = (devices * growth_percent + 99) // 100
        required = devices + reserve + 1
        requests.append(dict(segment=name, devices=devices, reserve=reserve, required=required,
                             prefix=prefix_for(required)))
    if method == "flsm":
        common = min(row["prefix"] for row in requests)
        for row in requests:
            row["prefix"] = common
    cursor, plan = int(root.network_address), []
    for item in sorted(requests, key=lambda row: (row["prefix"], row["segment"])):
        size = 1 << (32 - item["prefix"])
        start = (cursor + size - 1) // size * size
        if start + size - 1 > int(root.broadcast_address):
            raise ValueError("PARENT_TOO_SMALL")
        net = IPv4Network((start, item["prefix"]))
        capacity = net.num_addresses - 2
        plan.append({**item, "network": str(net), "netmask": str(net.netmask),
                     "broadcast": str(net.broadcast_address), "first_host": str(net.network_address + 1),
                     "last_host": str(net.broadcast_address - 1), "gateway": str(net.network_address + 1),
                     "first_device": str(net.network_address + 2),
                     "last_planned_device": str(net.network_address + item["required"]),
                     "capacity": capacity, "spare": capacity - item["required"]})
        cursor = int(net.broadcast_address) + 1
    errors = check_plan(parent, plan)
    if errors:
        raise ValueError(";".join(errors))
    return plan


def check_plan(parent, plan):
    root, errors, nets = _root(parent), [], []
    for row in plan:
        name = row.get("segment", "?")
        try:
            net = IPv4Network(row["network"], strict=True)
            gateway = IPv4Address(row["gateway"])
        except (ValueError, KeyError, TypeError):
            errors.append(f"FORMAT:{name}")
            continue
        if net.prefixlen > 30:
            errors.append(f"UNSUPPORTED_LAN_PREFIX:{name}")
        if not net.subnet_of(root):
            errors.append(f"OUTSIDE_PARENT:{name}")
        if type(row.get("required")) is not int or not 1 <= row["required"] <= net.num_addresses - 2:
            errors.append(f"CAPACITY:{name}")
        if not net.network_address < gateway < net.broadcast_address:
            errors.append(f"GATEWAY:{name}")
        nets.append((name, net))
    for (n1, a), (n2, b) in combinations(nets, 2):
        if a.overlaps(b):
            errors.append(f"OVERLAP:{n1}:{n2}")
    return errors


def considers_local(source, destination):
    return IPv4Address(destination) in IPv4Interface(source).network


def check_hosts(plan, hosts):
    segments = {row["segment"]: IPv4Network(row["network"], strict=True) for row in plan}
    used = {IPv4Address(row["gateway"]): f"gateway:{row['segment']}" for row in plan}
    errors = []
    for name, segment, value in hosts:
        try:
            address, network = IPv4Address(value), segments[segment]
        except (ValueError, KeyError, TypeError):
            errors.append(f"FORMAT:{name}")
            continue
        if not network.network_address < address < network.broadcast_address:
            errors.append(f"HOST_ADDRESS:{name}")
        if address in used:
            errors.append(f"DUPLICATE_ADDRESS:{name}")
        used[address] = name
    return errors
