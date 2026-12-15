# Lateo POC — profilo ROBUST

[![CI](https://github.com/lateo-im/lateo-poc/actions/workflows/ci.yml/badge.svg)](https://github.com/lateo-im/lateo-poc/actions/workflows/ci.yml)

Proof of concept sperimentale della catena end-to-end Lateo: due client, un relay HTTP locale, contatto tramite link con impronta, handshake ibrido e messaggi cifrati con ratchet.

**Non è software di produzione e non è stato sottoposto ad audit.** Serve a verificare che le scelte del profilo ROBUST possano funzionare insieme con primitive pubbliche e implementazioni esistenti.

Per contribuire, leggere la [guida operativa](AGENTS.md) e la [roadmap](ROADMAP.md). Le revisioni delle PR e le decisioni sui follow-up sono registrate nei documenti di release readiness di [`poc-0.3.0`](docs/poc-0.3.0-release-readiness.md) e del [workstream sul ratchet](docs/ratchet-state-machine-release-readiness.md); per quest’ultimo sono disponibili le [note di rilascio di `poc-0.4.0`](docs/ratchet-state-machine-release-notes.md).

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
- ricezione fuori ordine con skipped keys limitate per generazione, pending store, replay cache e drain autenticato in due passaggi;
- limiti espliciti per stato pendente, replay ed eventi diagnostici, validazione strutturale prima dell’ammissione e guardie terminali dopo desincronizzazione o abbandono;
- nessuna firma sui messaggi.

Nel POC `EPOCH = 3` e `M = 2`, quindi la demo osserva sntrup761 ai messaggi 3 e 6 e McEliece al messaggio 6 di ciascuna direzione. Sono parametri brevi scelti per il test, non quelli raccomandati dalla bozza di protocollo.

## Dipendenze

- Python 3.12;
- compilatore C, CMake, Ninja, Git, Make e Valgrind;
- `capstone` 5.0.6 per i controlli instruction-set del build libmceliece;
- `cbor2` 6.3.0;
- `cryptography` 44.0.2;
- `liboqs-python` 0.16.0.2;
- shared library `liboqs` per **sntrup761** e **SLH-DSA**;
- `libmceliece` 20260622 per **Classic McEliece 6960119 non-`pc`**, con `librandombytes` e `libcpucycles`.

La validazione registrata usa `liboqs` **0.18.0-dev**, commit `b1cbbb105ca2e1822ccbf8e981cd7a966ec23244`. Tutti gli archivi sorgente sono immutabili e verificati prima dell’estrazione:

| Componente | Versione | SHA-256 |
| --- | --- | --- |
| liboqs | commit `b1cbbb105ca2e1822ccbf8e981cd7a966ec23244` | `9562d5d94cbc1a93314382346d418b3da67bce1955a70bad08e55942628a9cae` |
| libmceliece | 20260622 | `a30b93fcc51281881a31007c0b82cdfaff532a9d2dba87c7f99760f1f83266b7` |
| librandombytes | 20240318 | `fae6fb839096e54ce8abb6dc8ae46ed67b02034474e83cbda088eddd2e584641` |
| libcpucycles | 20260901 | `c914c7275952ed00bb188e1170409c83b61abfd0b828cdb2b5a87275be43344e` |

Il bootstrap non dipende da rami upstream mobili e qualsiasi mismatch arresta la procedura senza fallback. Il backend McEliece è separato da liboqs perché OQS ha disabilitato Classic McEliece per default in 0.17 e ne prevede la rimozione in 0.18, salvo cambiamenti; questa è una migrazione di implementazione, non una modifica dell’algoritmo o del protocollo.

In questo snapshot l’identificatore pubblico SLH-DSA è `SLH_DSA_PURE_SHA2_192S`. Il binding 0.16.0.2 segnala un warning perché il numero di versione non coincide con liboqs 0.18.0-dev: i round-trip e tutti i test sono stati eseguiti realmente, ma per la beta occorre fissare una coppia di release ufficialmente compatibili ed eliminare il warning.

## Serializzazione del protocollo e JSON del relay

Link, bundle, payload firmati, foglie OPK, transcript, fingerprint, associated data AEAD e buste init, ready e messaggi usano **CBOR deterministico RFC 8949** tramite `protocol_dumps()` e `protocol_loads()` in `lateo_poc/serialization.py`.

La libreria scelta è [cbor2](https://github.com/agronholm/cbor2), fissata alla versione 6.3.0. Offre encoding canonico e opzioni di decoding rigoroso. Il POC usa la variante **length-first core deterministic encoding** di RFC 8949 §4.2.3: preferred serialization, soltanto lunghezze definite e chiavi di mappa ordinate in modo deterministico. Il decoder rifiuta anche encoding non preferito, mappe non ordinate, chiavi duplicate e dati dopo il primo oggetto CBOR.

Il data model del protocollo è limitato a mappe con chiavi testuali, array, testo, byte string e interi nel range CBOR a 64 bit. Float, NaN, Infinity, booleani, `null`, tag, set, tuple, riferimenti ciclici e altri tipi non previsti sono rifiutati. Lo stesso oggetto produce quindi gli stessi byte indipendentemente dall’ordine di inserimento delle chiavi.

`relay_json_dumps()` e `relay_json_loads()` sono riservate esclusivamente alle richieste e risposte HTTP amministrative del relay. Un bundle può essere trasportato dentro una risposta JSON, ma firme e fingerprint sono sempre calcolati sulla sua serializzazione CBOR deterministica, mai sui byte JSON.

## Bootstrap dell’ambiente

L’ambiente di sviluppo non è persistente: alberi dei sorgenti e delle build, pacchetti Python installati, variabili d’ambiente e directory temporanee possono sparire fra una sessione e l’altra o dopo il reset di una sandbox. `bootstrap.py` è l’unico entry point idempotente che verifica o ripristina l’ambiente:

```bash
python3 bootstrap.py          # verify or provision everything; rebuild only what is missing
python3 bootstrap.py --check  # report the environment status without modifying anything
```

Il bootstrap:

- controlla Python 3.12, compilatore C, CMake, Ninja, Git, Make e Valgrind; non installa pacchetti di sistema, ma segnala soltanto quelli mancanti;
- verifica le shared library locali caricandole e controllando versione/algoritmi liboqs e i tre simboli ELF pubblici `mceliece_kem_6960119_{keypair,enc,dec}` (mappati dalle macro C `mceliece6960119_*`), invece di limitarsi a verificare che dei file esistano;
- quando una libreria manca o non è compatibile, scarica soltanto gli archivi fissati, ne verifica lo SHA-256, li estrae e compila liboqs con la configurazione CMake minima e libmceliece con il suo flusso upstream; qualsiasi mismatch arresta il bootstrap senza fallback su sorgenti diversi;
- installa le dipendenze Python da `requirements.txt` soltanto quando una manca o ha una versione diversa;
- non importa mai `oqs`: `liboqs-python` ha un installer on-demand che potrebbe compilare silenziosamente una liboqs diversa e non fissata in `~/_oqs`, e il bootstrap non deve attivarlo. Per lo stesso motivo, rendere sempre visibile la libreria compilata con `LD_LIBRARY_PATH`, come mostrato sotto, prima di importare `oqs`.

Le esecuzioni ripetute su un ambiente valido non scaricano, configurano o compilano nulla. Le opzioni (`--source-dir`, `--build-dir`, `--native-dir`, `--downloads-dir`, `--parallel`) usano per default le directory indicate sotto; CI richiama lo stesso entry point con directory sotto `$RUNNER_TEMP`.

Artefatti locali non persistenti, tutti gitignored, eliminabili in sicurezza e ricreabili rieseguendo il bootstrap:

| Directory | Contenuto | Stamp locale |
| --- | --- | --- |
| `liboqs/` | sorgenti liboqs estratti al commit fissato | `liboqs/.lateo-bootstrap.json` |
| `liboqs-build/` | build tree con `lib/liboqs.so.*` | `liboqs-build/.lateo-bootstrap.json` |
| `native/` | sorgenti/build delle dipendenze McEliece e prefix privato in `native/prefix` | stamp per componente nelle directory sorgente/build |
| `downloads/` | archivi dei sorgenti scaricati | — |

I file di stamp registrano ciò che è stato predisposto: una modifica del pin, della configurazione CMake o della versione del bootstrap provoca una nuova predisposizione pulita invece del riuso di artefatti obsoleti.

## Esecuzione

Dalla directory del POC, dopo il bootstrap:

```bash
export LD_LIBRARY_PATH="$PWD/liboqs-build/lib:$PWD/native/prefix/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
python3 demo.py
```

La demo avvia automaticamente il relay su `127.0.0.1` con una porta libera, genera Alice e Bob, esegue l’handshake e scambia dodici messaggi attraverso richieste HTTP reali. Non stampa né trasmette chiavi private.

Eseguire i test:

```bash
python3 -m unittest discover -s tests -v
```

La suite di questa revisione comprende **84 test**, inclusi determinismo e canonicalità CBOR, ripetibilità di handshake ed envelope con input fissi, vettori end-to-end pubblicati e consumati dai test, scambio bidirezionale, code pairwise, refresh PQ, consegna fuori ordine e drain, limiti di memoria e costo, replay, desincronizzazione, abbandono e registry dei manifest. L’esito canonico della validazione è quello della CI sul commit corrente.

## Vettori di test

Manifest versionati e language-neutral sono pubblicati in [`test-vectors/robust/`](test-vectors/robust/README.md) in due famiglie: manifest fondazionali per i componenti deterministici (CBOR deterministico, H256, HKDF, combiner, impegni Merkle delle OPK, padding e AEAD) e manifest di protocollo per scenari end-to-end completi: handshake ROBUST e ratchet bidirezionale da uno stato iniziale fissato. Il manifest attivo `ratchet-v2.json` copre consegna ordinata e fuori ordine, skipped keys, pending drain, replay, deferral per capacità, errori di autenticazione e desincronizzazione; `ratchet-v1.json` resta archiviato e congelato byte per byte. `manifest-registry.json` registra ogni manifest con stato e digest, senza registrare sé stesso. La suite Python consuma ogni voce attiva e verifica l’inventario e i digest dei manifest archiviati. JSON è limitato ai manifest dei vettori; gli oggetti di protocollo rappresentati in quei file sono comunque codificati in CBOR deterministico prima dell’uso crittografico.

Ogni vettore identifica la propria origine. I vettori standard upstream citano la fonte, mentre quelli generati da Lateo offrono copertura di regressione e interoperabilità, non una prova indipendente di correttezza crittografica. Chiavi fisse e shared secret sono indicati esplicitamente come materiale pubblico riservato ai test. La [documentazione del formato](test-vectors/robust/README.md) specifica schema dei manifest, codifiche binarie, operazioni e categorie di errore attese per consumer indipendenti.

## Test deterministico del protocollo

`Client` e `Session` accettano un argomento keyword-only `test_hooks` al confine del protocollo Python. Se omesso, vengono selezionati i provider di produzione: generazione sicura X25519 ed Ed25519, liboqs per sntrup761 e SLH-DSA, libmceliece per Classic McEliece e `os.urandom` per materiale delle code e nonce AEAD. Analogamente, `aead_seal()` conserva il default sicuro di un nonce da 12 byte generato con `os.urandom`, pur accettando un nonce esplicito per i test a input fissi. Nessuna sorgente di casualità viene sostituita a livello di processo e i provider di produzione non offrono generazione deterministica delle chiavi.

`ProtocolTestHooks` richiede esplicitamente ogni dipendenza per entropia, nonce, chiavi classiche, KEM e SLH-DSA. I provider deterministici risiedono in `tests/deterministic.py`, fuori dal pacchetto di produzione, così da non poter selezionare accidentalmente una configurazione di produzione parzialmente deterministica. La fixture interna `tests/fixtures/protocol-randomness.json` contiene seed, chiavi, ciphertext, shared secret e firme pubblici e riservati ai test. Non è un formato language-neutral stabile e non deve mai essere usata come materiale chiave o configurazione di un client reale.

### Perché sono necessarie fixture PQ registrate

L’analisi ha usato il commit liboqs fissato e `liboqs-python` 0.16.0.2 documentati sopra. Entrambi i KEM configurati riportano `length_keypair_seed == 0`, quindi il metodo generico `generate_keypair_seed()` del binding non è disponibile per nessuno dei due algoritmi. L’API KEM Python pubblica espone `encap_secret()` randomizzato, ma nessun metodo di incapsulamento deterministico. In particolare, il simbolo nativo derandomizzato di Classic McEliece non è esposto da questo binding; la suite non lo aggira con chiamate `ctypes` private. La stessa chiave SLH-DSA registrata e lo stesso messaggio hanno inoltre prodotto firme valide diverse, confermando che la firma richiede output registrati per ottenere bundle ripetibili. Non è stato usato il cambio globale dei random byte di liboqs.

L’adapter delle fixture riproduce keypair KEM, incapsulamenti e firme SLH-DSA registrati. Decapsulamento KEM reale e verifica SLH-DSA reale controllano comunque la coerenza del materiale registrato, ma nello scenario deterministico non avvengono generazione, firma e incapsulamento PQ randomizzati. Alice e Bob riutilizzano deliberatamente le stesse keypair KEM e SLH-DSA pubbliche e test-only per contenere la fixture: è una semplificazione della fixture, non una raccomandazione di protocollo.

### Copertura e limiti

- `tests/test_determinism.py` esegue due client e due sessioni nuovi a partire dagli stessi input fissi. Confronta codifiche di bundle e link, transcript dell’handshake e catene iniziali, buste init e ready, sei messaggi per direzione, eventi DH e PQ del ratchet e stato finale speculare. Queste asserzioni coprono composizione del protocollo e transizioni di stato deterministiche, non una verifica crittografica indipendente.
- Decapsulamento KEM reale e verifica SLH-DSA in quello scenario restano controlli dipendenti dai backend del materiale registrato e non sostituiscono nuovi round-trip delle primitive.
- `tests/test_mceliece_backend.py` verifica un round-trip libmceliece fresco con le dimensioni esatte e decapsula tutti i tre ciphertext McEliece pubblicati in handshake e ratchet attivo, richiedendo gli stessi shared secret registrati con liboqs. I manifest non sono stati riregistrati né modificati.
- `tests/test_poc.py` resta la suite di integrazione separata con primitive reali: ogni esecuzione genera chiavi e firme nuove, esegue nuovi incapsulamenti e decapsulamenti KEM, usa nonce sicuri e scambia messaggi attraverso il relay HTTP reale.
- `tests/test_vectors.py` ora fornisce direttamente i nonce AEAD invece di applicare monkeypatch a `os.urandom`.
- I vettori handshake pubblicati in `test-vectors/robust/handshake-v1.json` riproducono l’intero handshake attraverso gli stessi hook e il relay reale su un indirizzo loopback fissato; `tests/test_handshake_vectors.py` consuma ogni voce, positiva e negativa.
- I vettori ratchet attivi in `test-vectors/robust/ratchet-v2.json` riproducono il ratchet da uno stato iniziale fissato attraverso gli stessi hook e il relay reale su un secondo indirizzo loopback fissato; `tests/test_ratchet_vectors.py` consuma ogni voce, inclusi recupero fuori ordine, drain, replay, errori e limiti. La chiave pubblica McEliece del peer non è duplicata: è fissata tramite SHA-256 e ricavata da `handshake-v1.json`. Il v1 archiviato conserva soltanto il consumer di integrità del digest.
- I vettori pubblicati non dimostrano ancora interoperabilità con un’altra implementazione né correttezza crittografica indipendente. La perdita permanente di envelope con input DH/PQ resta irrecuperabile con il wire format corrente e richiede lavoro canonico separato.

## CI

Il workflow [CI](.github/workflows/ci.yml) viene eseguito su ogni `push` e `pull_request` con Ubuntu 24.04 e Python 3.12. Dopo aver installato gli strumenti di build, richiama lo stesso `bootstrap.py` dell'ambiente locale con le directory sotto `$RUNNER_TEMP`, esegue tutti i test e infine avvia `python3 demo.py`: la configurazione locale e quella di CI non divergono.

Sorgenti, archivi e build nativi restano nella directory temporanea del runner e non vengono caricati artefatti. Il warning di compatibilità liboqs/liboqs-python resta visibile nei log dei test e della demo. La CI non esegue `mceliece-fulltest`: round-trip, simboli e vettori pubblicati sono verificati, ma il supporto upstream completo richiede la sua suite dedicata. Questa resta una limitazione accettata del POC e un gate esplicito prima della beta, non un’asserzione di validazione indipendente.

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
14. vettori del ratchet bidirezionale pubblicati in formato language-neutral e consumati dai test: stato iniziale fisso, catene e chiavi di messaggio, ratchet DH, refresh PQ, replay e recupero fuori ordine;
15. macchina a stati di ricezione: pending e drain, skipped keys monouso, validazione header/hex, limiti e overflow, replay cache, event ring, snapshot atomici, desincronizzazione, abbandono e interleaving avversari;
16. registry dei manifest: inventario completo, un solo manifest ratchet attivo, consumer comportamentali e digest dei manifest archiviati.

## Struttura

```text
lateo_poc/
├── __init__.py
├── crypto_core.py   # primitive, combiner, AEAD, padding
├── mceliece.py      # adapter ctypes per libmceliece 6960119 non-pc
├── serialization.py # CBOR del protocollo e JSON amministrativo separati
├── merkle.py        # lotti OPK e percorsi di autenticazione
├── relay.py         # directory e code HTTP in memoria
└── client.py        # identità, handshake, sessioni e ratchet
demo.py              # scenario Alice/Bob
bootstrap.py         # entry point idempotente dell'ambiente
native_bootstrap.py  # pin e build delle dipendenze native McEliece
requirements.txt
AGENTS.md            # regole operative per contributori e agenti
ROADMAP.md           # workstream e criteri di release
docs/poc-0.3.0-release-readiness.md
docs/ratchet-state-machine-release-readiness.md
docs/ratchet-state-machine-release-notes.md
tests/
├── deterministic.py           # provider deterministici esclusivamente per test
├── fixtures/
│   └── protocol-randomness.json
├── test_determinism.py
├── test_handshake_vectors.py  # consumer dei vettori handshake pubblicati
├── test_manifest_registry.py  # inventario e digest dei manifest
├── test_mceliece_backend.py   # round-trip e vettori McEliece esistenti
├── test_poc.py
├── test_ratchet_state_machine.py
├── test_ratchet_vectors.py    # consumer dei vettori ratchet pubblicati
├── test_serialization.py
├── test_vectors.py
└── vector_support.py
test-vectors/robust/           # manifest attivi, archivi e registry
LICENSE              # AGPL-3.0
```

## Limiti deliberati

Questo POC non chiude le questioni aperte della bozza e non va presentato come un’implementazione completa di SimpleX o Signal:

- la perdita permanente di un envelope con input DH/PQ è irrecuperabile con il wire format corrente: pending limitato, eventuale desincronizzazione o abbandono e nuovo agreement; retransmission contract e chain/epoch identifier sono lavoro canonico separato;
- un gap forgiato oltre `MAX_SKIP` può desincronizzare la sessione prima dell’autenticazione. È una limitazione di policy accettata per il POC, equivalente a un DoS del relay, da riesaminare prima della beta;
- il ratchet PQ incapsula segreti freschi verso le chiavi KEM dei bundle. Dimostra il post-quantum **dentro** la catena, ma non la forward secrecy del design definitivo: servono prekey/epoche PQ fresche e la loro rotazione;
- identità e sessioni sono soltanto in memoria, senza storage cifrato o ripristino;
- il relay è loopback-only, senza persistenza, anti-spam, autorizzazione evoluta della directory o protezione dai pattern di traffico;
- la directory pubblica permette la sostituzione dei bundle; l’impronta out-of-band rileva la sostituzione rispetto al link, ma non sostituisce un design completo di rotazione e disponibilità;
- pending, skipped keys, replay cache ed eventi hanno limiti espliciti; il flooding può tuttavia eliminare i vecchi eventi diagnostici e un gap non colmato può richiedere l’abbandono;
- `H256` resta SHA-512 troncato a 32 byte; la serializzazione del protocollo è invece allineata a CBOR deterministico RFC 8949;
- niente gruppi, multi-dispositivo, Paranoid, Compliant o HQC;
- niente verifica formale, analisi side-channel o audit esterno.

Il workstream sul ratchet bounded out-of-order è implementato e revisionato. La migrazione McEliece a libmceliece è completata con CI verde su `main` e non ha modificato protocollo o vettori. Il successivo workstream di protocollo riguarda prekey PQ fresche e rotazione, con design review separata prima dell’implementazione; il production-core ADR resta separato. Sequenza operativa, limiti e follow-up sono definiti nella [roadmap](ROADMAP.md) e nel [record di release readiness](docs/ratchet-state-machine-release-readiness.md).

## Licenza

Codice: **GNU AGPL-3.0**. Le primitive restano soggette alle rispettive licenze upstream.
