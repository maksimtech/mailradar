# MailRadar: risposte alle sette domande NIS2 sul software

Revisione 1 · 2026-10-11 · vale per il ramo `main` e per le release successive alla 2026.44

Questo documento risponde alle domande che un cliente soggetto alla direttiva NIS2
(UE 2022/2555, recepita in Italia con il d.lgs. 138/2024) può porre a un fornitore di
software. Ogni affermazione verificabile nel repository è controllata dai test in
`tests/test_nis2_evidence.py`: se il codice cambia e il documento no, la CI fallisce.
Quello che il repository non può dimostrare è indicato con la data in cui è stato
verificato, oppure dichiarato assente.

La NIS2 non prevede una certificazione di prodotto: gli obblighi della direttiva
ricadono sui soggetti, non sugli strumenti che usano. Quello che segue sono le prove
che il fornitore è in grado di dare, non un attestato di conformità.

## 1. Di cosa è fatto il software

- Dipendenze dichiarate in `pyproject.toml`; risoluzione completa in `uv.lock`. La CI
  (workflow Quality) fallisce se `uv.lock` non corrisponde più a `pyproject.toml`.
  L'immagine Docker installa le versioni di `uv.lock` con i loro hash
  (`pip install --require-hashes`), senza risolvere di nuovo gli intervalli di
  `pyproject.toml`, e la costruzione si ferma se il lock non soddisfa MailRadar
  (`pip check`); lo controlla `tests/test_docker_contract.py`.
- Ogni release su GitHub porta in allegato due SBOM in formato CycloneDX 1.5:
  quella dell'immagine Docker, pacchetti di sistema inclusi, e quella dell'ambiente
  Python del pacchetto installato da sorgente (vedi la tabella al punto 6).
- Provenienza firmata: le wheel su PyPI hanno un'attestazione PEP 740 firmata con
  Sigstore dal workflow di pubblicazione; le immagini su Docker Hub
  (`maksimtech/mailradar`) hanno un'attestazione di provenienza SLSA generata da
  BuildKit al momento del push. Dalle release successive al 2026-11-25 il pacchetto
  è costruito in un job senza il token di PyPI, con strumenti di build fissati per
  hash, e caricato da un job che non installa né esegue nulla: l'unico che può
  ottenere quel token (`tests/test_publish_contract.py`).
- Licenze: il workflow Licenses fallisce se una dipendenza è sotto GPL, AGPL o LGPL.

## 2. Chi può vedere cosa, dentro l'applicazione

MailRadar è uno strumento a riga di comando che gira sul sistema di chi lo esegue. Non
ha account, sessioni, ruoli né un'interfaccia multiutente, quindi non implementa
controlli di accesso: l'accesso al sistema su cui gira è responsabilità dell'operatore.
Una matrice ruoli-permessi non esiste perché non ci sono ruoli.

L'immagine Docker gira come utente non privilegiato `mailradar`, UID 1000.

## 3. Se succede qualcosa, si può ricostruire chi ha fatto cosa

MailRadar non tiene un registro proprio: scrive i risultati su stdout e gli errori su
stderr, e la conservazione dei log è a carico di chi lo esegue. Non contiene telemetria
e non invia nulla al fornitore.

Contatta però servizi esterni, e il cliente deve saperlo per valutarne l'uso:

<!-- hosts:start -->
| Host | Quando | Cosa riceve |
| --- | --- | --- |
| `crt.sh` | `discover` | il dominio analizzato |
| `rdap.org` | `discover` | il dominio analizzato |
| `keys.openpgp.org` | `check`, `batch`, `report`, `send`, `discover` | indirizzi del dominio analizzato: security@, dpo@, admin@, postmaster@, privacy@ e quelli trovati da `discover` |
| `keyserver.ubuntu.com` | `check`, `batch`, `report`, `send`, `discover` | gli stessi indirizzi |
| `eur-lex.europa.eu` | `check`, `report`, quando ci sono rilievi da citare | il riferimento dell'atto e degli articoli citati |
| `publications.europa.eu` | come sopra | come sopra |
| `www.normattiva.it` | come sopra | come sopra |
| `1.1.1.1` | `check`, `batch`, `report`, `send`, solo se tutti i resolver DNS del sistema hanno un indirizzo privato o locale e il dominio, letto da loro, risulta senza SPF, DMARC e DKIM | il nome del dominio analizzato, in due interrogazioni TXT (`<dominio>` e `_dmarc.<dominio>`); è il resolver pubblico di Cloudflare, chiesto per distinguere una vista DNS interna da record davvero assenti |
<!-- hosts:end -->

Oltre a questi, raggiunge il dominio analizzato e chi esso indica:

- interrogazioni DNS attraverso il resolver del sistema (MX, SPF, DMARC, DKIM, BIMI,
  MTA-STS, TLS-RPT); per ogni MX, il record TLSA di `_25._tcp.<mx>`, chiesto con il flag
  AD per sapere se il resolver lo ha validato con DNSSEC; con `discover`, anche il SOA e i
  TXT del dominio, in cerca di indirizzi di contatto;
- `https://mta-sts.<dominio>/.well-known/mta-sts.txt`;
- l'immagine SVG all'indirizzo che il record BIMI del dominio pubblica, su qualunque host;
- con `discover`, le pagine pubbliche del sito del dominio e di al massimo dieci
  sottodomini trovati su crt.sh;
- con `mailradar send`, il server SMTP indicato dall'utente, che riceve il report e
  l'indirizzo del destinatario. È l'unico comando che consegna il report a un terzo, e lo fa
  solo su richiesta esplicita.

Le richieste dei testi di legge e quelle alle pagine del sito fatte da `discover` si
presentano con uno User-Agent che indica questo repository; le altre portano quello
predefinito della libreria httpx (`python-httpx/<versione>`).

Su disco MailRadar scrive solo la cache dei testi di legge citati, in
`~/.mailradar/law_cache.json` (oppure nella cartella indicata da `MAILRADAR_HOME`). La
cache non contiene dati sui domini analizzati.

## 4. Come arrivano gli aggiornamenti, e in quanto tempo

La politica completa è in `SECURITY.md`: fonti di monitoraggio, tempi di risposta,
notifica ai clienti, procedura di rollback. In sintesi:

- le correzioni escono con la release successiva, che può arrivare fino a un mese dopo
  la precedente; per una vulnerabilità con CVSS pari o superiore a 9.0 il cliente che
  ha indicato un contatto di sicurezza viene avvisato entro 48 ore dalla presa in
  carico, anche se la correzione non è ancora pronta;
- le vulnerabilità accettate, con motivazione e data di revisione, sono in
  `SECURITY-EXCEPTIONS.toml`;
- ogni versione ha un tag Docker dedicato (es. `maksimtech/mailradar:v2026.44`) che le
  ricostruzioni settimanali non sovrascrivono, e un digest SHA256 immutabile; il
  rollback consiste nel tornare a quel tag o a quel digest;
- l'immagine `latest` viene ricostruita ogni settimana per incorporare le patch di
  sicurezza di Debian;
- dal 2026-11-24 gli aggiornamenti delle dipendenze li chiede Renovate
  (`.github/renovate.json`), come in apkradar, al posto di Dependabot
  (`.github/dependabot.yml`, tolto quel giorno): ogni giovedì le dipendenze Python,
  `uv.lock`, le GitHub Actions e l'immagine di uv con cui si costruisce l'immagine Docker,
  prese almeno 14 giorni dopo l'uscita (la regola è anche
  in `uv`, `[tool.uv] exclude-newer`); gli aggiornamenti per una vulnerabilità nota
  arrivano subito, senza attesa. I limiti inferiori in `pyproject.toml` si alzano a mano,
  quando il codice ne ha bisogno.

Contatto per le segnalazioni: security@maksimtech.com.

## 5. Il codice viene controllato prima di andare in produzione

Analisi automatiche, ciascuna con il proprio workflow in `.github/workflows`:

<!-- scanners:start -->
| Strumento | Cosa controlla | Quando |
| --- | --- | --- |
| `CodeQL` | analisi statica del codice | ogni pull request, ogni push su `main`, ogni settimana |
| `Bandit` | analisi statica di sicurezza Python | ogni pull request, ogni push su `main`, ogni settimana |
| `Trivy` | vulnerabilità note, alte e critiche, nei file del repository e nell'immagine costruita dal Dockerfile della pull request, prima che venga unita | ogni pull request, ogni push su `main`, ogni settimana |
| `SonarCloud` | qualità, duplicazioni e copertura | ogni pull request, ogni push su `main` |
| `Docker Scout` | vulnerabilità note nell'immagine | ogni push su `main`, ogni build dell'immagine, ogni settimana |
| `Security Posture` | raccoglie gli avvisi pubblicati dagli altri e fallisce se un avviso alto o critico non ha un'eccezione motivata | ogni pull request, ogni push su `main`, ogni settimana |
| `CodSpeed` | prestazioni: esegue i benchmark del repository e pubblica sulla pull request il confronto con `main`; non blocca il merge | ogni pull request che tocca codice, test o `pyproject.toml`, ogni push su `main` |
| `mutmut` | mutation testing: verifica che i test si accorgano delle modifiche al codice | ogni settimana |
<!-- scanners:end -->

A questi si aggiungono i test automatici (pytest, con copertura inviata a Codecov),
ruff e mypy nel workflow Quality.

Le regole del ramo `main`, lette dalle impostazioni del repository il 2026-10-12,
impongono che ogni modifica passi da una pull request, unita solo con squash e senza
approvazioni richieste, e che superi tre controlli: test, Quality e CodeQL; vietano la
cancellazione del ramo e la riscrittura della storia. Non prevedono eccezioni, nemmeno
per l'account del manutentore: anche il commit che aggiorna il numero di versione
arriva su `main` attraverso una pull request. Fino a quel giorno l'account del
manutentore era configurato per poterle scavalcare. Security Posture gira su ogni pull
request ma non è tra i controlli obbligatori.

MailRadar ha un manutentore unico. Non c'è nessuna revisione obbligatoria da parte di
una seconda persona: le pull request vengono unite dal manutentore dopo che la CI è
verde. È un limite noto di un progetto con una sola persona.

## 6. Qualcuno dall'esterno ha provato a entrare

Non è stato eseguito un penetration test. Esiste una scansione automatica continua
delle vulnerabilità note, descritta al punto 5, ma non è un penetration test: non ha un
ambito concordato, non è condotta da un tester indipendente e non produce un rapporto
con vulnerabilità trovate e correzioni datate.

Ogni release porta in allegato i risultati datati di quella scansione, insieme alle
SBOM:

<!-- assets:start -->
| File allegato alla release | Contenuto |
| --- | --- |
| `sbom-image-<versione>.cdx.json` | SBOM CycloneDX 1.5 dell'immagine Docker della versione |
| `sbom-source-<versione>.cdx.json` | SBOM CycloneDX 1.5 dell'ambiente Python del pacchetto |
| `trivy-image-<versione>-<data>.json` | vulnerabilità note nell'immagine, scansione Trivy |
| `trivy-fs-<versione>-<data>.json` | vulnerabilità note nei file del repository al tag, scansione Trivy |
| `EVIDENCE-<versione>.md` | cosa sono questi file, quando e da quale commit sono stati prodotti |
<!-- assets:end -->

Se a un tag il repository non contiene un file che Trivy sappia analizzare, come un
lockfile, il rapporto `trivy-fs` di quella release è vuoto. Un rapporto vuoto non
indica l'assenza di vulnerabilità, e in quel caso la nota `EVIDENCE` lo dice.

## 7. E se il fornitore sparisce

Il codice sorgente è pubblico su <https://github.com/maksimtech/mailradar> con licenza
MIT, e resta accessibile indipendentemente dalle sorti commerciali del fornitore. Le
versioni pubblicate restano su PyPI e su Docker Hub.

MailRadar non conserva dati del cliente: tutto l'output è prodotto sull'infrastruttura
di chi lo esegue, quindi non c'è nulla da esportare.

Una clausola contrattuale su questo punto va concordata caso per caso e fatta rivedere
da un legale.
