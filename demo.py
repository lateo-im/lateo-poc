"""Demo end-to-end Lateo ROBUST con relay HTTP locale reale."""
import time

from lateo_poc import relay
from lateo_poc.client import Client
from lateo_poc.serialization import protocol_dumps


def main():
    server = relay.start(0)
    base = f"http://127.0.0.1:{server.server_address[1]}"
    print(f"Relay locale: {base}")
    try:
        started = time.perf_counter()
        print("\n[1/4] Generazione delle identità ROBUST (solo sui client)...")
        alice = Client("Alice", base, opk_count=4)
        bob = Client("Bob", base, opk_count=4)
        print(f"      completata in {time.perf_counter() - started:.2f} s")
        print(f"      bundle Bob: {len(protocol_dumps(bob.static)):,} byte")
        print(f"      link Bob:   {len(protocol_dumps(bob.link))} byte")
        print(f"      fingerprint: {bob.link['fp'][:16]}…{bob.link['fp'][-8:]}")

        print("\n[2/4] Handshake X25519 + sntrup761 + Classic McEliece...")
        session_a = alice.initiate(bob.link, "Ciao Bob: primo messaggio nel init.")
        accepted = bob.accept_next()
        assert len(accepted) == 1
        session_b, first = accepted[0]
        assert session_a.sid == session_b.sid
        assert session_a.poll() == []  # conferma ready e attivazione coda pairwise
        print(f"      Bob ha decifrato: {first!r}")
        print(f"      sessione: {session_a.sid.hex()}")
        print(f"      coda Alice → Bob: {session_a.send_queue['qid'][:16]}…")
        print(f"      coda Bob → Alice: {session_b.send_queue['qid'][:16]}…")
        print(f"      OPK privata residua su Bob: {len(bob.opk_secrets)}")

        print("\n[3/4] Sei messaggi Alice → Bob...")
        expected_a = [f"Alice → Bob, messaggio {i}" for i in range(1, 7)]
        for text in expected_a:
            session_a.send(text)
        received_a = session_b.poll()
        assert received_a == expected_a
        for text in received_a:
            print(f"      Bob riceve: {text}")

        print("\n[4/4] Sei messaggi Bob → Alice...")
        expected_b = [f"Bob → Alice, risposta {i}" for i in range(1, 7)]
        for text in expected_b:
            session_b.send(text)
        received_b = session_a.poll()
        assert received_b == expected_b
        for text in received_b:
            print(f"      Alice riceve: {text}")

        print("\nEventi del ratchet verificati:")
        for event in session_a.events:
            print(f"      Alice: {event}")
        print("\nDimensioni blob sul relay:")
        print(f"      init: {len(session_a.last_init_blob):,} caratteri base64")
        print(f"      ultimo messaggio: {len(session_a.last_blob):,} caratteri base64")
        print("\nDEMO COMPLETATA: handshake, code, AEAD e ratchet PQ funzionano.")
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
