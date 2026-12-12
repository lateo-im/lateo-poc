"""Merkle tree minimale per i lotti di one-time prekey (bozza sez. 6)."""
from .crypto_core import H256


def _leaf(item: bytes) -> bytes:
    return H256(b"lateo/opk-leaf/" + item)


def _node(a: bytes, b: bytes) -> bytes:
    return H256(b"lateo/opk-node/" + a + b)


def build_root(items: list[bytes]) -> bytes:
    if not items:
        raise ValueError("lotto vuoto")
    level = [_leaf(i) for i in items]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def path_for(items: list[bytes], index: int) -> list[dict]:
    """Percorso di autenticazione: lista di {side, hash(hex)}."""
    level = [_leaf(i) for i in items]
    path, idx = [], index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sibling = idx ^ 1
        path.append({"side": "L" if sibling < idx else "R",
                     "hash": level[sibling].hex()})
        idx //= 2
        level = [_node(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return path


def verify_path(item: bytes, path: list[dict], root: bytes) -> bool:
    h = _leaf(item)
    for step in path:
        sib = bytes.fromhex(step["hash"])
        h = _node(sib, h) if step["side"] == "L" else _node(h, sib)
    return h == root
