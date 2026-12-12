"""Serializzazione del protocollo e del relay, deliberatamente separate.

Le strutture crittografiche usano CBOR deterministico RFC 8949. Il JSON è
limitato alle richieste e risposte amministrative del relay e non deve essere
usato per firme, hash, transcript, associated data o buste del protocollo.
"""
import json

import cbor2

_MIN_INT = -(1 << 64)
_MAX_INT = (1 << 64) - 1


def _validate_protocol_value(
    value, path: str = "$", ancestors: set[int] | None = None
) -> None:
    """Limita il data model ai soli tipi previsti dal protocollo POC."""
    value_type = type(value)
    if value_type is int:
        if not _MIN_INT <= value <= _MAX_INT:
            raise ValueError(f"intero fuori dal range CBOR a 64 bit: {path}")
        return
    if value_type in (str, bytes):
        return
    if value_type is float:
        raise TypeError(f"float, NaN e Infinity non ammessi: {path}")
    if value_type not in (list, dict):
        raise TypeError(f"tipo non previsto dal protocollo: {value_type.__name__}")

    ancestors = set() if ancestors is None else ancestors
    identity = id(value)
    if identity in ancestors:
        raise TypeError(f"riferimento ciclico non ammesso: {path}")
    ancestors.add(identity)
    try:
        if value_type is list:
            for index, item in enumerate(value):
                _validate_protocol_value(item, f"{path}[{index}]", ancestors)
        else:
            for key, item in value.items():
                if type(key) is not str:
                    raise TypeError(f"chiave di mappa non testuale: {path}")
                _validate_protocol_value(item, f"{path}.{key}", ancestors)
    finally:
        ancestors.remove(identity)


def protocol_dumps(obj) -> bytes:
    """Serializza una struttura del protocollo in CBOR deterministico.

    cbor2 usa preferred serialization, lunghezze definite e l'ordinamento
    length-first delle chiavi definito da RFC 8949, sezione 4.2.3.
    """
    _validate_protocol_value(obj)
    return cbor2.dumps(obj, canonical=True)


def protocol_loads(data: bytes):
    """Decodifica un solo oggetto CBOR, richiedendone la forma deterministica."""
    if type(data) is not bytes:
        raise TypeError("il CBOR del protocollo deve essere una byte string")
    try:
        obj = cbor2.loads(
            data,
            allow_indefinite=False,
            allow_duplicate_keys=False,
            strict_hashable_types=True,
        )
    except Exception as exc:
        raise ValueError("CBOR del protocollo non decodificabile") from exc
    _validate_protocol_value(obj)
    if protocol_dumps(obj) != data:
        raise ValueError("CBOR del protocollo non deterministico o con dati extra")
    return obj


def relay_json_dumps(obj) -> bytes:
    """Serializza JSON esclusivamente per il trasporto amministrativo del relay."""
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def relay_json_loads(data):
    """Decodifica JSON esclusivamente dal trasporto amministrativo del relay."""
    return json.loads(data)
