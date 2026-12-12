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
- compilatore C, CMake e Ninja;
- `cryptography` 44.0.2;
- `liboqs-python` 0.16.0.2;
- shared library `liboqs` con i tre algoritmi necessari.

La validazione registrata usa `liboqs` **0.18.0-dev**, commit `b1cbbb105ca2e1822ccbf8e981cd7a966ec23244`. Lo SHA-256 dell’archivio `main` usato durante la build è:

```text
91ef582a17b4cdd98ffe69ce2f0415ed3f128961183368a9731dfddd8426f712
```

In questo snapshot l’identificatore pubblico SLH-DSA è `SLH_DSA_PURE_SHA2_192S`. Il binding 0.16.0.2 segnala un warning perché il numero di versione non coincide con liboqs 0.18.0-dev: i round-trip e tutti i test sono stati eseguiti realmente, ma per la beta occorre fissare una coppia di release ufficialmente compatibili ed eliminare il warning.

## Build ed esecuzione

Dalla directory del POC:

```bash
python3 -m pip install -r requirements.txt
```

Compilare una copia locale di liboqs con soltanto gli algoritmi necessari:

```bash
git clone https://github.com/open-quantum-safe/liboqs.git
git -C liboqs checkout b1cbbb105ca2e1822ccbf8e981cd7a966ec23244
cmake -S liboqs -B liboqs-build -GNinja \
  -DBUILD_SHARED_LIBS=ON \
  -DOQS_BUILD_ONLY_LIB=ON \
  -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON \
  "-DOQS_MINIMAL_BUILD=KEM_ntruprime_sntrup761;KEM_classic_mceliece_6960119;SIG_slh_dsa_pure_sha2_192s"
cmake --build liboqs-build --parallel 2
```

Rendere visibile la shared library e avviare la demo:

```bash
export LD_LIBRARY_PATH="$PWD/liboqs-build/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
python3 demo.py
```

La demo avvia automaticamente il relay su `127.0.0.1` con una porta libera, genera Alice e Bob, esegue l’handshake e scambia dodici messaggi attraverso richieste HTTP reali. Non stampa né trasmette chiavi private.

Eseguire i test:

```bash
python3 -m unittest discover -s tests -v
```

Risultato della validazione del 12 dicembre 2026: **10 test superati**, inclusi scambio bidirezionale, code pairwise, entrambi i refresh PQ e replay.

## CI

Il workflow [CI](.github/workflows/ci.yml) viene eseguito su ogni `push` e `pull_request` con Ubuntu 24.04 e Python 3.12. Scarica liboqs al commit fissato sopra, lo compila con la configurazione minimale documentata, installa le dipendenze da `requirements.txt`, esegue i 10 test e infine avvia `python3 demo.py`.

Sorgente e build di liboqs restano nella directory temporanea del runner e non vengono caricati artefatti. Il warning di compatibilità liboqs/liboqs-python resta visibile nei log dei test e della demo.

## Test inclusi

1. vettore KAT fisso del combiner ROBUST;
2. albero di Merkle dispari, percorsi validi e manomissioni;
3. padding valido, troncato e non nullo;
4. rifiuto di un ciphertext AEAD manomesso;
5. firma composita non riducibile alla sola componente Ed25519;
6. handshake, code pairwise, ratchet e refresh end-to-end;
7. assenza delle chiavi private nel bundle pubblicato;
8. rifiuto di profilo incoerente e sostituzione/downgrade di un algoritmo;
9. rimozione OPK dopo lo scarico;
10. rifiuto di fingerprint errata e di replay.

## Struttura

```text
lateo_poc/
├── __init__.py
├── crypto_core.py   # primitive, combiner, AEAD, padding
├── merkle.py        # lotti OPK e percorsi di autenticazione
├── relay.py         # directory e code HTTP in memoria
└── client.py        # identità, handshake, sessioni e ratchet
demo.py              # scenario Alice/Bob
requirements.txt
tests/test_poc.py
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
- JSON ordinato non è CBOR deterministico RFC 8949; `H256` è SHA-512 troncato a 32 byte;
- niente gruppi, multi-dispositivo, Paranoid, Compliant o HQC;
- niente verifica formale, analisi side-channel o audit esterno.

Il passo successivo consigliato è trasformare il ratchet semplificato in una macchina a stati con skipped keys e prekey PQ fresche, mantenendo questi test come regressione e aggiungendo vettori ufficiali per serializzazione e handshake.

## Licenza

Codice: **GNU AGPL-3.0**. Le primitive restano soggette alle rispettive licenze upstream.
