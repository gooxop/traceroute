# Traceroute

Небольшая утилита для определения маршрута до IPv4- или IPv6-адреса по ICMP, TCP или UDP. Для каждого перехода выводятся номер, IP-адрес (или `*` при таймауте) и время ответа. Опция `-v` добавляет ASN, полученный через WHOIS.

## Установка

```bash
python -m pip install -r requirements.txt
```

Для отправки пакетов могут потребоваться права администратора; в Windows также установите Npcap.

## Запуск

```bash
python traceroute.py [-t SECONDS] [-p PORT] [-n HOPS] [-v] IP_ADDRESS {tcp|udp|icmp}
```

- `-t` — таймаут в секундах, по умолчанию `2`.
- `-p` — порт назначения для TCP/UDP (по умолчанию TCP `80`, UDP `33434`).
- `-n` — максимальное число переходов, по умолчанию `30`.
- `-v` — показывать ASN через WHOIS (Team Cymru, TCP/43).

Примеры:

```bash
python traceroute.py -p 53 1.1.1.1 udp
python traceroute.py -v 2606:4700:4700::1111 icmp
```
