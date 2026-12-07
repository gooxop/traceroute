#!/usr/bin/env python3
"""Простой traceroute для IPv4/IPv6 с ICMP, TCP и UDP."""

import argparse
import ipaddress
import math
import random
import socket
import sys
import time
from typing import Optional, Union

try:
    from scapy.all import (
        ICMP,
        ICMPv6EchoReply,
        ICMPv6EchoRequest,
        IP,
        IPv6,
        TCP,
        UDP,
        sr1,
    )
except ImportError:
    print("Не найден Scapy. Установите зависимости: pip install -r requirements.txt", file=sys.stderr)
    raise SystemExit(1)


WHOIS_TIMEOUT = 3.0


def positive_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("значение должно быть конечным числом больше нуля")
    return number


def positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("значение должно быть не меньше 1")
    return number


def whois_asn(address: str) -> Optional[str]:
    """Получает ASN через обычный WHOIS-запрос к сервису Team Cymru."""
    try:
        with socket.create_connection(("whois.cymru.com", 43), timeout=WHOIS_TIMEOUT) as conn:
            conn.settimeout(WHOIS_TIMEOUT)
            conn.sendall(f"-v {address}\r\n".encode("ascii"))
            chunks = []
            total_bytes = 0
            while total_bytes < 65536:
                try:
                    data = conn.recv(min(4096, 65536 - total_bytes))
                except socket.timeout:
                    break
                if not data:
                    break
                chunks.append(data)
                total_bytes += len(data)
    except OSError:
        return None

    for line in b"".join(chunks).decode("utf-8", errors="replace").splitlines():
        fields = [field.strip() for field in line.split("|")]
        if fields and fields[0].isdigit():
            return f"AS{fields[0]}"
    return None


def make_packet(target: Union[ipaddress.IPv4Address, ipaddress.IPv6Address],
                protocol: str, hop: int, port: Optional[int]):
    source_port = random.randint(49152, 65535)
    if target.version == 4:
        network = IP(dst=str(target), ttl=hop)
        if protocol == "icmp":
            transport = ICMP(type=8)
        elif protocol == "udp":
            transport = UDP(sport=source_port, dport=port)
        else:
            transport = TCP(sport=source_port, dport=port, flags="S")
    else:
        network = IPv6(dst=str(target), hlim=hop)
        if protocol == "icmp":
            transport = ICMPv6EchoRequest()
        elif protocol == "udp":
            transport = UDP(sport=source_port, dport=port)
        else:
            transport = TCP(sport=source_port, dport=port, flags="S")
    return network / transport


def response_address(reply) -> Optional[str]:
    if IP in reply:
        return reply[IP].src
    if IPv6 in reply:
        return reply[IPv6].src
    return None


def reached_target(reply, target, protocol: str) -> bool:
    source = response_address(reply)
    if source is None or ipaddress.ip_address(source) != target:
        return False
    if protocol == "icmp":
        if target.version == 4:
            return ICMP in reply and reply[ICMP].type == 0
        return ICMPv6EchoReply in reply
    # Для TCP/UDP любой ответ от целевого адреса завершает трассировку.
    return True


def trace(target, protocol: str, timeout: float, max_hops: int,
          port: Optional[int], show_asn: bool) -> None:
    asn_cache: dict[str, Optional[str]] = {}
    for hop in range(1, max_hops + 1):
        packet = make_packet(target, protocol, hop, port)
        started = time.monotonic()
        reply = sr1(packet, timeout=timeout, verbose=0)
        elapsed_ms = (time.monotonic() - started) * 1000

        address = response_address(reply) if reply is not None else None
        columns = [str(hop), address or "*"]
        if show_asn:
            asn = None
            if address is not None:
                if address not in asn_cache:
                    asn_cache[address] = whois_asn(address)
                asn = asn_cache[address]
            columns.append(f"[{asn or 'AS?'}]")
        columns.append(f"[{elapsed_ms:.2f} ms]")
        print(" ".join(columns), flush=True)

        if reply is not None and reached_target(reply, target, protocol):
            break


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="traceroute",
        description="Показывает маршрут до IPv4/IPv6-адреса с помощью ICMP, TCP или UDP.",
    )
    parser.add_argument("-t", type=positive_float, default=2.0, metavar="SECONDS",
                        help="таймаут ожидания ответа в секундах (по умолчанию: 2)")
    parser.add_argument("-p", type=int, metavar="PORT",
                        help="порт назначения для TCP или UDP")
    parser.add_argument("-n", type=positive_int, default=30, metavar="HOPS",
                        help="максимальное количество запросов (по умолчанию: 30)")
    parser.add_argument("-v", action="store_true", help="показывать номер автономной системы (ASN)")
    parser.add_argument("address", help="IPv4- или IPv6-адрес назначения")
    parser.add_argument("protocol", choices=("tcp", "udp", "icmp"), help="протокол трассировки")
    args = parser.parse_args()

    try:
        target = ipaddress.ip_address(args.address)
    except ValueError:
        parser.error("укажите корректный IP-адрес")

    if args.protocol == "icmp" and args.p is not None:
        parser.error("опция -p используется только с TCP или UDP")
    if args.p is not None and not 1 <= args.p <= 65535:
        parser.error("порт должен быть в диапазоне 1–65535")
    port = args.p if args.p is not None else (80 if args.protocol == "tcp" else 33434)

    try:
        trace(target, args.protocol, args.t, args.n, port, args.v)
    except OSError as error:
        print(f"traceroute: ошибка доступа к сетевому сокету: {error}", file=sys.stderr)
        print("Запустите программу с правами администратора и установите Npcap (Windows).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
