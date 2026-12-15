# Pubblicazione verificata di VELTRIS 1.0.0

Questi file preparano una sola release del repository pubblico **VitoWolf/VELTRIS-Downloads**. Il workflow si avvia esclusivamente con **workflow_dispatch**, sul branch principale **main**. Non modifica il repository dei sorgenti e non pubblica il feed degli aggiornamenti.

## File da inserire nel repository

- **.github/workflows/publish-veltris-1.0.0.yml**: workflow manuale.
- **.github/scripts/publish_verified.py**: trasporto, ricostruzione e pubblicazione verificata.
- **.github/scripts/test_publish_verified.py**: test offline facoltativi per chi mantiene gli script.

L'azione checkout è fissata al commit ufficiale d23441a48e516b6c34aea4fa41551a30e30af803, corrispondente a v6.1.0. Il runner previsto è Ubuntu 24.04 con Python 3, compilatore C e make. Non sono richiesti pacchetti Python esterni, chiavi di firma o accesso ai sorgenti privati.

## Unico input: release_request

L'input è una stringa JSON, passata allo script tramite variabile d'ambiente. I campi non vengono interpolati nei comandi della shell.

    {
      "schema": 1,
      "kit": {
        "size": 16096063,
        "sha256": "4c39e44e8f9d0e0fb1f20991d4af1558dc2185298605243a568b75c3583a5e37",
        "parts": [
          {
            "blob_sha": "<SHA-1 Git del blob, 40 cifre esadecimali minuscole>",
            "size": 524288,
            "sha256": "<SHA-256 dei byte della parte, 64 cifre esadecimali minuscole>"
          }
        ]
      }
    }

L'esempio mostra la struttura: occorre usare l'intero array del release-request.json generato insieme al kit, senza riordinare né omettere parti. Il trasporto approvato contiene **31 parti**: 30 da 524.288 byte e una da 367.423 byte. I blob devono già essere presenti nello stesso repository pubblico. Il workflow non crea né modifica quei blob.

Il limite è di 64 parti, al massimo 1 MiB ciascuna, con totale massimo 32 MiB. Il totale deve corrispondere alla dimensione fissata del kit. Lo script controlla ogni SHA-1 Git canonico, ogni SHA-256 e la dimensione, poi ricontrolla SHA-256 e dimensione del kit concatenato. Kit e output finali hanno valori fissati nel codice: l'input non può scegliere altri binari da eseguire o distribuire.

Campi facoltativi:

- **body**: note della release in UTF-8, massimo 12.000 byte.
- **extra_assets**: massimo otto file di testo UTF-8, ciascuno entro 1 MiB, con campi name, blob_sha, size, sha256. Sono ammessi soltanto nomi semplici con estensione .md, .txt o .json. Se omesso, vengono pubblicati soltanto i due binari.

Il manifesto del trasporto, i percorsi locali e le credenziali non devono essere aggiunti a questi campi.

## Fasi e credenziali

1. **Fetch** legge i blob via API GitHub, verifica i dati e prepara una directory temporanea nuova. GITHUB_TOKEN è presente solo in questa fase e in quella di pubblicazione.
2. **Rebuild** estrae esclusivamente file regolari non eseguibili del kit già verificato, con limiti di 4.096 voci, 32 MiB per file e 64 MiB totali. Percorsi esterni, collisioni, link, dispositivi e ZIP cifrati vengono rifiutati. Scarica e verifica zlib 1.4, la compila in una directory temporanea e verifica che Python la carichi. Esegue quindi il ricostruttore fissato nel kit, che recupera gli otto componenti pubblici e rigenera i byte originali. Questa fase non riceve GITHUB_TOKEN o GH_TOKEN; i subprocess ricevono un ambiente esplicitamente ristretto, senza credenziali o impostazioni Python/loader ereditate.
3. **Publish** ricalcola dimensioni e SHA-256 degli output. Crea una release in bozza, carica gli allegati mancanti, controlla per ciascuno dimensione, stato uploaded e digest SHA-256 restituito dall'API. Pubblica solo quando l'intero insieme coincide.

Il token temporaneo ha soltanto il permesso contents:write del repository corrente. Le richieste autenticate usano esclusivamente api.github.com e uploads.github.com; non seguono redirect e non trasmettono il token ai fornitori dei runtime. L'esclusione delle credenziali dall'ambiente non è un sandbox del sistema operativo: il kit è codice già revisionato, identificato da uno specifico SHA-256.

Non vengono eseguiti i file Windows, ricompilata l'applicazione o generata una nuova firma. La ricostruzione mantiene i contenitori firmati già approvati.

## Artefatti fissati

| File | Dimensione in byte | SHA-256 |
| --- | ---: | --- |
| VELTRIS-Setup-1.0.0.exe | 538797568 | 0f93dbd060b5903771bbb9556e187dedbf75e4faa4a75fa08f70be45c8392a39 |
| VELTRIS-1.0.0.veltris-update | 531107697 | 5b34f3a7ec70d496d890e40c741165865c683818a3ddbb5c468aefd60084971d |
| SHA256SUMS.txt | 185 | c2d7005e920a3623902d36b352132405fe5d5d60cfdb046a3c2286df3ae12ca4 |

SHA256SUMS.txt viene verificato localmente; il workflow pubblica i primi due file. Il payload intermedio rimane temporaneo e non è un allegato della release.

zlib è recuperata da https://zlib.net/fossils/zlib-1.4.tar.gz con SHA-256 02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584. Una versione diversa non è accettata.

## Interruzioni e ripetizione

Il workflow non elimina né sovrascrive allegati. Una nuova esecuzione può riutilizzare soltanto una bozza identificata dallo stesso input e allegati già corrispondenti a dimensione e digest attesi. Un allegato estraneo, un digest diverso o una release non riconosciuta interrompono il lavoro. Una release già pubblicata e perfettamente corrispondente viene soltanto verificata.

Un'interruzione prima dell'ultima richiesta di pubblicazione lascia la release in bozza. Se la connessione si interrompe durante l'ultima richiesta, lo stato della pubblicazione può essere incerto: controllare la release o ripetere lo stesso workflow, che la verifica senza sostituire i file. Il digest API assente non viene considerato un successo.

Il commit del workflow deve coincidere con HEAD del branch principale anche prima della pubblicazione. Se main cambia durante la ricostruzione, avviare nuovamente il workflow dal commit attuale. Lo script non richiede permessi aggiuntivi per modificare workflow o riscrivere tag.

Dopo il successo, il riepilogo di GitHub Actions e il receipt temporaneo publication-receipt.json riportano ID, nomi, dimensioni e digest degli allegati verificati. Il feed firmato channel/stable.json va pubblicato separatamente, soltanto dopo la verifica della release.

## Verifiche locali

Per eseguire i test senza rete né effetti sul repository:

    python3 .github/scripts/test_publish_verified.py

I test coprono input e digest, esclusione delle credenziali, estrazione, output fissati, riuso senza sovrascrittura, errori di caricamento e passaggio da bozza a release. Le operazioni GitHub dei test sono simulate. Il controllo locale del kit reale e dei due output non equivale a una prova su GitHub Actions o a una prova di esecuzione Windows/NAS.

## Documentazione ufficiale

- [API Git blobs](https://docs.github.com/en/rest/git/blobs?apiVersion=2026-03-10)
- [API release](https://docs.github.com/en/rest/releases/releases?apiVersion=2026-03-10)
- [API allegati e digest](https://docs.github.com/en/rest/releases/assets?apiVersion=2026-03-10)
- [Input e sicurezza dei workflow](https://docs.github.com/en/actions/reference/security/secure-use)
- [Commit fissato di actions/checkout](https://github.com/actions/checkout/commit/d23441a48e516b6c34aea4fa41551a30e30af803)
