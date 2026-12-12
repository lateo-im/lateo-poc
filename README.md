# Lateo POC — profilo ROBUST

[![CI](https://github.com/lateo-im/lateo-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/lateo-im/lateo-poc/actions/workflows/ci.yml)

Proof of concept sperimentale della catena end-to-end Lateo: due client, un relay HTTP locale, contatto tramite link con impronta, handshake ibrido e messaggi cifrati con ratchet.

**Non è software di produzione e non è stato sottoposto ad audit.** Serve a verificare che le scelte del profilo ROBUST possano funzionare insieme con primitive pubbliche e implementazioni esistenti.

## Cosa dimostra

- generazione delle chiavi private soltanto sui client;
- nessuna identità globale e nessuna directory utenti;
- bundle autenticati con firma composita **Ed25519 + SLH-DSA**, con verifica AND e domain separation;
- lotti di one-time prekey X25519 impegnati in una radice di Merkle;
- link di circa 200 byte con `v`, `profile`, `relay`, `channel` e `fp`: la chiave McEliece da circa 1 MB resta nel bundle, non nel link o nel QR;
- verifica dell’impronta prima di accettare il bundle;
- handshake in stile X3DH con quattro DH quando è presente la OPK;
- incapsulamento verso **sntrup761** e **Classic McEliece 6960119**;
- combiner HKDF legato a link, bundle, ephemeral key, ciphertext, profilo e registry algoritmi;
- rimozione della OPK pubblica sul relay allo scarico ed eliminazione di quella privata sul client dopo l’uso;
- due code unidirezionali pairwise: la coda pubblica di contatto viene usata per l’init, poi Bob crea una coda dedicata Alice → Bob e la comunica con una conferma `ready` cifrata;
- messaggi con **ChaCha20-Poly1305**, padding a blocchi di 4096 byte e profilo/algoritmi dentro la busta cifrata;
- DH ratchet al cambio di direzione e KDF chain a ogni messaggio;
- refresh sntrup761 a ogni epoca e McEliece ogni `M` epoche;
- nessuna firma sui messaggi.

Nel POC `EPOCH = 3` e `M = 2`, quindi la demo osserva sntrup761 ai messaggi 3 e 6 e McEliece al messaggio 6 di ciascuna direzione. Sono parametri brevi scelti per il test, non quelli raccomandati dalla bozza di protocollo.

## Dipendenze

- Python 3.12;
- compilatore C, CMake, Ninja e Git;
- `cbor2` 6.3.0;
- `cryptography` 44.0.2;
- `liboqs-python` 0.16.0.2;
- shared library `liboqs` con i tre algoritmi necessari.

La validazione registrata usa `liboqs` **0.18.0-dev**, commit `b1cbbb105ca2e1822ccbf8e981cd7a966ec23244`. Lo SHA-256 dell’archivio `main` usato durante la build è:

```text
91ef582a17b4cdd98ffe69ce2f0415ed3f128961183368a9731dfddd8426f712
```

In questo snapshot l’identificatore pubblico SLH-DSA è `SLH_DSA_PURE_SHA2_192S`. Il binding 0.16.0.2 segnala un warning perché il numero di versione non coincide con liboqs 0.18.0-dev: i round-trip e tutti i test sono stati eseguiti realmente, ma per la beta occorre fissare una coppia di release ufficialmente compatibili ed eliminare il warning.

## Serializzazione del protocollo e JSON del relay

La precedente deviazione «JSON ordinato invece di CBOR deterministico» è rimossa. Link, bundle, payload firmati, foglie OPK, transcript, fingerprint, associated data AEAD e buste init, ready e messaggi usano **CBOR deterministico RFC 8949** tramite `protocol_dumps()` e `protocol_loads()` in `lateo_poc/serialization.py`.

La libreria scelta è [cbor2](https://github.com/agronholm/cbor2), mantenuta attivamente e fissata alla versione 6.3.0. Offre encoding canonico e opzioni di decoding rigoroso. Il POC usa la variante **length-first core deterministic encoding** di RFC 8949 §4.2.3: preferred serialization, soltanto lunghezze definite e chiavi di mappa ordinate in modo deterministico. Il decoder rifiuta anche encoding non preferito, mappe non ordinate, chiavi duplicate e dati dopo il primo oggetto CBOR.

Il data model del protocollo è limitato a mappe con chiavi testuali, array, testo, byte string e interi nel range CBOR a 64 bit. Float, NaN, Infinity, booleani, `null`, tag, set, tuple, riferimenti ciclici e altri tipi non previsti sono rifiutati. Lo stesso oggetto produce quindi gli stessi byte indipendentemente dall’ordine di inserimento delle chiavi.

`relay_json_dumps()` e `relay_json_loads()` sono riservate esclusivamente alle richieste e risposte HTTP amministrative del relay. Un bundle può essere trasportato dentro una risposta JSON, ma firme e fingerprint sono sempre calcolati sulla sua serializzazione CBOR deterministica, mai sui byte JSON.

## Environment bootstrap

The development environment is not persistent: local source and build trees, installed Python packages, environment variables and temporary directories may disappear between sessions or after a sandbox reset. `bootstrap.py` is the single, idempotent entry point that verifies or restores it:

```bash
python3 bootstrap.py          # verify or provision everything; rebuild only what is missing
python3 bootstrap.py --check  # report the environment status without modifying anything
```

The bootstrap:

- checks Python 3.12, a C compiler, CMake, Ninja and Git; it never installs system packages, it only diagnoses what is missing;
- verifies the local liboqs shared library by loading it and checking its version and all the algorithms the POC needs, not just that a file exists;
- when the library is missing or incompatible, confirms that upstream `main` still points at the pinned commit, downloads the documented `main` source archive, verifies its SHA-256 against the documented value, extracts it and builds it with the documented minimal CMake configuration; any mismatch stops the bootstrap instead of falling back to different source;
- installs the Python dependencies from `requirements.txt` only when one is missing or at a different version;
- never imports `oqs` itself: `liboqs-python` has an on-demand installer that would silently build a different, unpinned liboqs into `~/_oqs`, and the bootstrap must never trigger it. For the same reason, always make the built library visible with `LD_LIBRARY_PATH` as shown below before importing `oqs`.

Repeated runs on a valid environment download, configure and build nothing. Options (`--source-dir`, `--build-dir`, `--downloads-dir`, `--parallel`) default to the directories below; CI invokes the same entry point with directories under `$RUNNER_TEMP`.

Local, non-persistent artifacts (all gitignored, safe to delete at any time, recreated by rerunning the bootstrap):

| Directory | Content | Local stamp |
| --- | --- | --- |
| `liboqs/` | extracted liboqs source at the pinned commit | `liboqs/.lateo-bootstrap.json` |
| `liboqs-build/` | build tree with `lib/liboqs.so.*` | `liboqs-build/.lateo-bootstrap.json` |
| `downloads/` | downloaded source archive | — |

The stamp files record what was provisioned: a changed pin, CMake configuration or bootstrap version triggers a clean re-provision instead of reusing stale artifacts.

## Esecuzione

Dalla directory del POC, dopo il bootstrap:

```bash
export LD_LIBRARY_PATH="$PWD/liboqs-build/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
python3 demo.py
```

La demo avvia automaticamente il relay su `127.0.0.1` con una porta libera, genera Alice e Bob, esegue l’handshake e scambia dodici messaggi attraverso richieste HTTP reali. Non stampa né trasmette chiavi private.

Eseguire i test:

```bash
python3 -m unittest discover -s tests -v
```

Risultato della validazione del 13 dicembre 2026: **38 test superati**, inclusi determinismo e canonicalità CBOR, ripetibilità di handshake ed envelope con input fissi, vettori end-to-end dell'handshake e del ratchet bidirezionale pubblicati e consumati dai test, scambio bidirezionale, code pairwise, entrambi i refresh PQ e i rifiuti di replay e fuori ordine.

## Test vectors

Versioned language-neutral manifests are published under [`test-vectors/robust/`](test-vectors/robust/README.md) in two families: foundational manifests for the deterministic building blocks (deterministic CBOR, H256, HKDF, combiner, Merkle OPK commitments, padding, AEAD) and protocol manifests for the complete end-to-end scenarios: the ROBUST handshake (bundle and link verification, DH and KEM inputs and outputs, transcript and root-key derivation, initial chains and session id, init and ready processing, and the wrong-fingerprint, algorithm-downgrade, ciphertext-tampering and OPK-reuse rejections) and the ordered bidirectional ratchet from a fixed initial session state (pairwise queue activation, chain evolution in both directions, DH ratcheting on every direction change, sntrup761 refreshes at messages 3 and 6 and the Classic McEliece refresh at message 6 of each direction, and the replay and out-of-order rejections). The Python suite consumes every entry, including negative cases. JSON is restricted to the vector manifests; protocol objects represented in those files are still encoded with deterministic CBOR before cryptographic use.

Each vector identifies its origin. Upstream standard vectors cite their source, while Lateo-generated vectors provide regression and interoperability coverage, not independent proof of cryptographic correctness. Fixed keys and shared secrets are explicitly marked as public test-only material. The [vector format documentation](test-vectors/robust/README.md) specifies the manifest schema, binary encodings, operations, and expected error categories for independent consumers.

## Deterministic protocol testing

`Client` and `Session` accept a keyword-only `test_hooks` argument at the Python protocol boundary. Leaving it unset selects the original production providers: secure X25519 and Ed25519 generation, liboqs KEM and SLH-DSA operations, and `os.urandom` for queue material and AEAD nonces. `aead_seal()` likewise retains its secure 12-byte `os.urandom` default while accepting an explicit nonce for fixed-input tests. No process-wide randomness source is replaced, and no deterministic key generation is available through the production providers.

`ProtocolTestHooks` requires every entropy, nonce, classical-key, KEM, and SLH-DSA dependency explicitly. Its deterministic providers live in `tests/deterministic.py`, outside the production package, so a partially deterministic production configuration cannot be selected accidentally. The internal fixture `tests/fixtures/protocol-randomness.json` contains public test-only seeds, keys, ciphertexts, shared secrets, and signatures. It is not a stable language-neutral vector format and must never be used as key material or configuration for a real client.

### Why recorded PQ fixtures are necessary

The investigation used the pinned liboqs commit and `liboqs-python` 0.16.0.2 documented above. Both configured KEMs report `length_keypair_seed == 0`, so the binding's generic `generate_keypair_seed()` method is not available for either algorithm. The public Python KEM API exposes randomized `encap_secret()` but no deterministic encapsulation method. In particular, the native Classic McEliece derandomized symbol is not exposed by this binding; the test suite does not bypass it with private `ctypes` calls. The same recorded SLH-DSA key and message also produced different valid signatures, confirming that signing needs recorded outputs for repeatable bundles. Global liboqs random-byte switching was not used.

The fixture adapter replays recorded KEM keypairs, encapsulations, and SLH-DSA signatures. Real liboqs decapsulation and signature verification still check that the recordings are consistent, but randomized PQ generation, signing, and encapsulation do not occur in the deterministic scenario. Alice and Bob deliberately reuse the recorded public test-only KEM and SLH-DSA keypairs to keep the fixture bounded; this is a fixture simplification, not a protocol recommendation.

### Coverage and limits

- `tests/test_determinism.py` runs two fresh clients and sessions from identical fixed inputs. It compares bundle and link encodings, the handshake transcript and initial chains, init and ready envelopes, six messages in each direction, DH and PQ ratchet events, and final mirrored chain state. These assertions cover deterministic protocol composition and state transitions, not independent cryptographic correctness.
- Real KEM decapsulation and SLH-DSA verification in that scenario remain liboqs-dependent checks of the recorded material. They are not a substitute for fresh primitive round-trips.
- `tests/test_poc.py` remains the separate real-primitive integration suite: every run generates fresh keys and signatures, performs fresh KEM encapsulation/decapsulation, uses secure nonces, and exchanges messages through the real HTTP relay.
- `tests/test_vectors.py` now supplies AEAD nonces directly instead of monkeypatching `os.urandom`.
- The published handshake vectors in `test-vectors/robust/handshake-v1.json` replay the complete handshake through the same hooks and the real relay against a fixed loopback address; `tests/test_handshake_vectors.py` consumes every entry, positive and negative.
- The published ratchet vectors in `test-vectors/robust/ratchet-v1.json` replay the ordered ratchet from a fixed initial session state through the same hooks and the real relay against a second fixed loopback address; `tests/test_ratchet_vectors.py` consumes every entry, positive and negative, with state-unchanged assertions after each rejection. The peer McEliece public key is not duplicated: it is pinned by SHA-256 and taken from `handshake-v1.json`.
- The published vectors still do not prove interoperability with another implementation, and out-of-order delivery and skipped keys remain unsupported by the POC: the ratchet vectors pin the rejections, not a recovery mechanism. Those remain separate work items.

## CI

Il workflow [CI](.github/workflows/ci.yml) viene eseguito su ogni `push` e `pull_request` con Ubuntu 24.04 e Python 3.12. Dopo aver installato gli strumenti di build, richiama lo stesso `bootstrap.py` dell'ambiente locale con le directory sotto `$RUNNER_TEMP`, esegue tutti i test e infine avvia `python3 demo.py`: la configurazione locale e quella di CI non divergono.

Sorgente, archivi e build di liboqs restano nella directory temporanea del runner e non vengono caricati artefatti. Il warning di compatibilità liboqs/liboqs-python resta visibile nei log dei test e della demo.

## Test inclusi

1. CBOR deterministico, canonicalità e separazione dal JSON amministrativo;
2. vettore KAT fisso del combiner ROBUST;
3. albero di Merkle dispari, percorsi validi e manomissioni;
4. padding valido, troncato e non nullo;
5. rifiuto di un ciphertext AEAD manomesso;
6. firma composita non riducibile alla sola componente Ed25519;
7. handshake, code pairwise, ratchet e refresh end-to-end;
8. assenza delle chiavi private nel bundle pubblicato;
9. rifiuto di profilo incoerente e sostituzione/downgrade di un algoritmo;
10. rimozione OPK dopo lo scarico;
11. rifiuto di fingerprint errata e di replay;
12. ripetibilità di handshake, ready, envelope bidirezionali e stato del ratchet con hook espliciti e fixture PQ pubbliche riservate ai test;
13. vettori end-to-end dell'handshake pubblicati in formato language-neutral e consumati dai test: materiale pubblicato, derivazioni, envelope e i quattro rifiuti richiesti;
14. vettori del ratchet bidirezionale pubblicati in formato language-neutral e consumati dai test: stato iniziale di sessione fisso, catene e chiavi di messaggio, ratchet DH a ogni cambio di direzione, refresh PQ, e i rifiuti di replay e fuori ordine con stato invariato.

## Struttura

```text
lateo_poc/
├── __init__.py
├── crypto_core.py   # primitive, combiner, AEAD, padding
├── serialization.py # CBOR del protocollo e JSON amministrativo separati
├── merkle.py        # lotti OPK e percorsi di autenticazione
├── relay.py         # directory e code HTTP in memoria
└── client.py        # identità, handshake, sessioni e ratchet
demo.py              # scenario Alice/Bob
bootstrap.py         # bootstrap idempotente dell'ambiente (liboqs e dipendenze)
requirements.txt
tests/
├── deterministic.py           # provider deterministici esclusivamente per test
├── fixtures/
│   └── protocol-randomness.json
├── test_determinism.py
├── test_handshake_vectors.py  # consumer dei vettori handshake pubblicati
├── test_poc.py
├── test_ratchet_vectors.py    # consumer dei vettori ratchet pubblicati
├── test_serialization.py
├── test_vectors.py
└── vector_support.py
test-vectors/robust/           # manifest dei vettori (fondazionali + handshake + ratchet)
LICENSE              # AGPL-3.0
```

## Limiti deliberati

Questo POC non chiude le questioni aperte della bozza e non va presentato come un’implementazione completa di SimpleX o Signal:

- i messaggi devono arrivare in ordine; non ci sono skipped keys, `MAX_SKIP` o recupero dopo perdite;
- il ratchet PQ incapsula segreti freschi verso le chiavi KEM dei bundle. Dimostra il post-quantum **dentro** la catena, ma non la forward secrecy del design definitivo: servono prekey/epoche PQ fresche e la loro rotazione;
- identità e sessioni sono soltanto in memoria, senza storage cifrato o ripristino;
- il relay è loopback-only, senza persistenza, anti-spam, autorizzazione evoluta della directory o protezione dai pattern di traffico;
- la directory pubblica permette la sostituzione dei bundle; l’impronta out-of-band rileva la sostituzione rispetto al link, ma non sostituisce un design completo di rotazione e disponibilità;
- replay cache e stato non hanno gestione della capacità;
- `H256` resta SHA-512 troncato a 32 byte; la serializzazione del protocollo è invece allineata a CBOR deterministico RFC 8949;
- niente gruppi, multi-dispositivo, Paranoid, Compliant o HQC;
- niente verifica formale, analisi side-channel o audit esterno.

Il passo successivo consigliato è trasformare il ratchet semplificato in una macchina a stati con skipped keys e prekey PQ fresche, mantenendo questi test come regressione e aggiungendo vettori ufficiali per serializzazione e handshake.

## Licenza

Codice: **GNU AGPL-3.0**. Le primitive restano soggette alle rispettive licenze upstream.
