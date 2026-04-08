import json

from config import MAX_MESSAGE_SIZE


def recv_exact(sock, n: int) -> bytes | None:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def send_framed_json(sock, obj: dict) -> None:
    payload = json.dumps(obj).encode()
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


def recv_framed_json(sock) -> dict | None:
    raw_len = recv_exact(sock, 4)
    if raw_len is None:
        return None

    msg_len = int.from_bytes(raw_len, "big")
    if msg_len <= 0 or msg_len > MAX_MESSAGE_SIZE:
        raise ValueError("Invalid message length received.")

    payload = recv_exact(sock, msg_len)
    if payload is None:
        return None

    return json.loads(payload.decode())