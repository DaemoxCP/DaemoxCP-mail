# Aggiornare il pannello

[English](README.md) · **Italiano**

Scritta: 22 novembre 2026 · Ultima modifica: 29 dicembre 2026

Come sostituire il pannello che gira su un server con una release più nuova, e come tornare indietro. Fa tutto un
solo programma, `daemoxcp-mail-update`: lo lancia il pulsante *Installa* della pagina *Aggiornamenti*, e puoi
lanciarlo tu dal terminale del server. Mette il jar nuovo al suo posto e si ferma al primo segnale che qualcosa non
va. Se succede dopo lo scambio del jar, riporta da solo il pannello di prima. Quando glielo chiedi, riporta tutto il
server com'era, senza perdere la posta arrivata nel frattempo.

La posta funziona per tutto l'aggiornamento: si ferma solo il pannello, mentre riparte. Un aggiornamento riavvia
il pannello, quindi tutti devono rientrare. Alcune versioni, mentre partono, ricaricano anche nginx, PHP o Postfix, e
la webmail può non rispondere per un istante.

## Dov'è il programma

Il pannello lo installa come `/usr/local/sbin/daemoxcp-mail-update` a ogni avvio, dal suo jar: dopo un
aggiornamento è quello della versione nuova. Ogni release lo porta anche come `daemoxcp-mail-update.sh`. Quella copia
serve a un server nuovo (il [README](../../README.it.md) principale, passo 5) e a un pannello più vecchio della 1.0.3,
che non lo ha ancora:

```bash
fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
```

```bash
sha256 daemoxcp-mail-update.sh
```

Lo SHA-256 deve essere quello delle note della release. Poi, nei comandi qui sotto, scrivi
`sh daemoxcp-mail-update.sh` al posto di `daemoxcp-mail-update`.

`upgrade-panel.sh` e `rollback-panel.sh`, in questa cartella, sono i nomi usati fino alla 1.0.3. Funzionano ancora:
chiamano `daemoxcp-mail-update`.

## Cosa serve

Il programma controlla tutto questo prima di cambiare qualsiasi cosa, e si ferma se manca qualcosa:

- un server installato come dice il [README](../../README.it.md) principale, col pannello acceso come servizio
  `daemoxcp_mail`;
- FreeBSD sui boot environment di ZFS (`bectl check` deve riuscire), con almeno 1 GiB libero nel pool;
- nessun `pkg` in corso nello stesso momento, e nessun altro aggiornamento;
- per il terminale, una shell di root sul server.

## 1. Quale release

- **L'ultima release**, dalla pagina *Aggiornamenti*, o senza opzioni dal terminale. Quando il pannello trova una
  release più nuova (una volta al giorno, o con *Controlla adesso*), la pagina mostra *Installa la versione X*. Dal
  terminale, per vedere cosa installerebbe:

  ```bash
  daemoxcp-mail-update check
  ```

  Il programma scarica questi file della pagina della release, e nient'altro:
  - `daemoxcp-mail-release.txt`: prodotto, versione, build, commit e lo SHA-256 del jar;
  - `daemoxcp-mail-release.txt.sig`: la sua firma Ed25519, fatta con la chiave del progetto;
  - `daemoxcp-mail.jar`.

  Installa il jar solo se vale tutto questo:
  - la firma è valida con la chiave pubblica del progetto, scritta dentro il programma;
  - il prodotto è questo;
  - la versione è più nuova di quella in uso;
  - lo SHA-256 del jar è quello firmato.

  Una pagina, un rimando o un nome di file cambiati per strada non bastano a installare niente.
- **Una versione precisa**: `--version 1.0.3`, dal terminale. Deve comunque essere più nuova di quella in uso.
- **Un jar costruito da te**: su un computer qualsiasi con Java 25 e Maven, dal repository al commit che vuoi:

  ```bash
  tools/build-jar.sh
  ```

  Scrive `target/daemoxcp-mail.jar`, con dentro il numero di build e il commit (la pagina *Home* li mostra), e
  stampa lo SHA-256 del jar. Prendi lo SHA-256 sul computer dove l'hai costruito, non sul server. Crea una cartella
  per lui sul server:

  ```bash
  install -d -m 700 /root/panel-upgrade
  ```

  Copia lì il jar dal tuo computer:

  ```bash
  scp target/daemoxcp-mail.jar root@203.0.113.10:/root/panel-upgrade/
  ```

  Poi usa `--jar` e `--sha256`, come al punto 3.

## 2. Una casella di prova (consigliata, dal terminale)

Con `-m` e `-p` il programma prova anche, prima e dopo l'aggiornamento:

- l'accesso alla casella;
- una consegna alla casella (il messaggio di prova poi lo cancella);
- l'accesso alla webmail con indirizzo e password.

Crea apposta una casella in *Caselle*, per esempio `upgrade-test@example.com`. Metti la sua password su una riga,
in un file che solo root può leggere:

```bash
install -d -m 700 /root/panel-upgrade
```

```bash
install -m 600 /dev/null /root/panel-upgrade/test.pass
```

```bash
ee /root/panel-upgrade/test.pass
```

La password non esce mai da quel file: il programma la legge da lì e non la stampa.

## 3. L'aggiornamento

**Dalla pagina *Aggiornamenti*:** *Installa la versione X*, poi conferma (il pannello chiede la tua passkey). La
pagina mostra ogni passo mentre avanza. Poi aspetta mentre il pannello si riavvia e ti chiede di rientrare; dopo dice
com'è finita.

**Dal terminale**, da root:

```bash
daemoxcp-mail-update upgrade -m upgrade-test@example.com -p /root/panel-upgrade/test.pass
```

Senza casella di prova:

```bash
daemoxcp-mail-update upgrade
```

Con un jar costruito da te:

```bash
daemoxcp-mail-update upgrade --jar /root/panel-upgrade/daemoxcp-mail.jar --sha256 <SHA-256>
```

Ci vogliono pochi minuti. Se il terminale si chiude, l'aggiornamento va avanti da solo;
`daemoxcp-mail-update status` dice a che punto è. Ctrl-C lo ferma, come un controllo non passato. Cosa fa, in
ordine:

| Passo | Cosa fa | Si ferma se |
|---|---|---|
| 1 | la release: download, firma, impronta | la firma non è quella del progetto; la descrizione non è di questo prodotto, o non è più nuova del pannello in uso; il jar non è quello firmato, o non è un archivio integro, o non è la versione firmata |
| 2 | i controlli | non è lanciato da root, o non su FreeBSD; il pannello non è acceso come servizio; questo jar gira già; non c'è un boot environment di ZFS, o c'è meno di 1 GiB libero; c'è un `pkg` o un altro aggiornamento in corso |
| 3 | la fotografia dello stato del server: i servizi accesi in `rc.conf`, MySQL, le porte in ascolto, `nginx -t`, `postfix check`, `doveconf`, fail2ban, il pannello sulla porta 2096, MTA-STS sulla 443, la pagina di accesso della webmail, la casella di prova, i pacchetti bloccati | qualcosa è già spento o rifiutato: prima si sistema quello |
| 4 | ferma il pannello, crea il boot environment `before-panel-upgrade-<data>`, copia la cartella del pannello | il pannello non si ferma, oppure falliscono `bectl` o la copia: riaccende il pannello di prima |
| 5 | mette il jar nuovo al suo posto e lo avvia, poi legge il log dell'avvio | il pannello si spegne mentre parte, l'avvio non finisce in 15 minuti, o il log ha un avviso, un errore o un'eccezione |
| 6 | confronta lo stato con la fotografia | una riga è cambiata, oppure un pacchetto bloccato non lo è più (quelli bloccati da adesso si elencano e basta) |
| 7 | riavvia il pannello | il log del secondo avvio ha una migrazione o un avviso: al secondo avvio non deve restare niente da fare |
| 8 | confronta di nuovo lo stato con la fotografia | come al passo 6 |

Un avviso che anche il pannello di prima ha scritto al suo ultimo avvio, con le stesse parole, è uno stato del tuo server e non
ferma niente: non l'ha creato il programma, e tornare indietro non lo toglierebbe.

Con un jar costruito da te, il passo 1 è lo SHA-256 che hai dato.

Il primo avvio di una versione nuova può fare le sue migrazioni: i cambiamenti che allineano un server già
installato alla versione nuova. Il programma le elenca. Devono riuscire tutte, e il secondo avvio non deve trovare
più niente da fare.

Alla fine scrive `DONE`, e cosa lascia per tornare indietro. Tiene le tre cartelle di aggiornamento più recenti e i
tre boot environment più recenti che ha creato, e toglie quelli più vecchi: sono copie intere e vecchie del sistema.

### Se si ferma

Scrive `STOPPED`, il passo e il motivo. La pagina *Aggiornamenti* e `daemoxcp-mail-update status` dicono lo stesso.

- **Prima che il jar nuovo sia al suo posto** (passi da 1 a 4) non è cambiato niente: il pannello gira com'era.
- **Dopo** (passi da 5 a 8) il programma riporta da solo il pannello di prima (la sua cartella e il suo jar), e lo
  avvia. La pagina lo dice, e il boot environment resta per il ritorno completo qui sotto.

### Il registro dell'aggiornamento

Tutto quello che il programma vede va in una cartella accanto a quella del pannello, `/home/panel-upgrade-<data>/`.
La data è in UTC, e il programma stampa il nome della cartella quando comincia. `/home` sta fuori dai boot
environment, quindi la cartella resta anche tornando indietro. Contiene:

- `summary.txt`: i jar di prima e di dopo, il boot environment, l'esito e le migrazioni;
- la fotografia e lo stato dopo ogni avvio, con le differenze;
- il log di ogni avvio, e le migrazioni che ha fatto;
- la copia della cartella del pannello (`panel-dir.tar`) e il jar di prima.

Un aggiornamento avviato dalla pagina scrive anche quello che stampa in
`/var/log/daemoxcp-mail/panel-update-<data>.log`. L'ultimo stato di ogni aggiornamento è in
`/var/log/daemoxcp-mail/panel-update.status`.

Per rileggere un log con le stesse regole del programma:

```bash
daemoxcp-mail-update --check-log /home/panel-upgrade-<data>/first-start.log first
```

(`second` per il secondo avvio). Finisce con `outcome: go` oppure `outcome: STOPPED`.

## Tornare indietro

Dopo che il jar nuovo è partito, si torna indietro solo col programma. Copiare il jar vecchio sopra quello nuovo
non è un modo di tornare indietro, perché le migrazioni della versione nuova possono aver cambiato il sistema in
modi che il pannello di prima non conosce.

### Il pannello di prima

```bash
daemoxcp-mail-update rollback
```

Ferma il pannello, rimette la sua cartella e il suo jar dalla copia dell'ultimo aggiornamento, e lo avvia. La
cartella più nuova resta accanto, in `/home/panel.after-upgrade-<data>`. Il resto del sistema resta com'è adesso.
Per tornare da un aggiornamento più vecchio, dai il nome della sua cartella:
`daemoxcp-mail-update rollback /home/panel-upgrade-<data>`.

### Tutto com'era

```bash
daemoxcp-mail-update rollback --full
```

```bash
shutdown -r now
```

Non riavvia da solo, così scegli tu il momento; Postfix e Dovecot restano fermi finché non riavvii. Cosa fa:

- **Tiene la posta.** `/var/vmail` sta dentro il boot environment, quindi un semplice `bectl activate`
  perderebbe la posta arrivata dopo l'aggiornamento. Il programma ferma Postfix e Dovecot e copia la posta di
  adesso nel boot environment di prima. La posta che c'era al momento dell'aggiornamento resta accanto, in
  `/var/vmail.before-rollback-<data>`.
- **Attiva il boot environment** creato dall'aggiornamento, per il prossimo avvio.
- **Rimette la cartella del pannello** dalla sua copia. Quella di dopo l'aggiornamento resta accanto, in
  `/home/panel.after-upgrade-<data>`.
- **Rimette quello che le migrazioni hanno cambiato fuori dal boot environment**: i nomi di alcuni log in
  `/var/log` e il proprietario di due di loro. Toglie anche le caselle di sistema vuote in `/var/mail` degli utenti
  che prima non c'erano.

Dopo il riavvio tutto il sistema torna com'era al momento dell'aggiornamento, **MySQL compreso**. Domini, caselle
e alias creati dopo l'aggiornamento vanno rifatti, quindi conviene decidere presto. Se la coda di Postfix non è
vuota, torna quella di quel momento, e il programma lo dice.

Il ritorno indietro è stato provato più volte su una macchina di prova: ogni volta lo stato tornava uguale alla
fotografia e la posta arrivata dopo l'aggiornamento c'era ancora. Dopo essere tornati indietro, lo stesso
aggiornamento si può rifare.

## Dopo

- La pagina *Home* mostra la versione e la build nuove.
- *Diagnostica* → *Controlla tutto* non trova niente di nuovo.
- Nella pagina *Diagnostica*, *Gli utenti dei servizi* non ha avvisi.

Il prossimo aggiornamento riuscito toglie da solo le copie più vecchie, tenendo le tre più recenti. Per toglierne
una prima, quando il pannello nuovo ha funzionato per qualche giorno:

```bash
bectl destroy -o before-panel-upgrade-<data>
```

```bash
rm -r /home/panel-upgrade-<data>
```

Poi togli la casella di prova in *Caselle*, e il file con la sua password:

```bash
rm /root/panel-upgrade/test.pass
```
