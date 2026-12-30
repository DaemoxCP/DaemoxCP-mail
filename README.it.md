<div align="center">

<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/daemoxcp-mail-logo-dark.svg">
    <img src="docs/images/daemoxcp-mail-logo-light.svg" alt="DaemoxCP Mail" width="360">
  </picture>
</h1>

**Un server di posta completo e nativo, con il suo pannello di controllo — per il sistema operativo [FreeBSD](https://www.freebsd.org)®.**

Postfix · Dovecot · Rspamd · ClamAV · Redis® · MySQL · Roundcube · nginx · fail2ban · pf

<sub>FreeBSD is a registered trademark of The FreeBSD Foundation. DaemoxCP non è affiliato alla FreeBSD Foundation, né da essa sponsorizzato o approvato. Gli altri nomi appartengono ai loro titolari: [TRADEMARKS.md](TRADEMARKS.md).</sub>

`solo FreeBSD 15.1+` · `amd64 o arm64, provato solo su arm64` · `Java 25` · `AGPL-3.0` · `niente Docker, niente strato Linux` · `accesso senza password`

<a href="https://buymeacoffee.com/pietrogdamico"><img alt="Offrimi un caffè" src="https://img.shields.io/badge/Buy%20me%20a%20coffee-FFDD00" /></a>
<a href="https://www.paypal.com/paypalme/pietrogdamico28"><img alt="Dona con PayPal" src="https://img.shields.io/badge/PayPal-donate-00457C" /></a>
<a href="https://www.patreon.com/cw/pietrogdamico"><img alt="Dona con Patreon" src="https://img.shields.io/badge/Patreon-donate-000000" /></a>

[Novità su Telegram](https://t.me/DaemoxCP) · [Chat su Telegram](https://t.me/DaemoxCPchat)

[English](README.md) · **Italiano**

Scritta: 17 novembre 2026 · Ultima modifica: 30 dicembre 2026

<img src="docs/screenshots/it/home.png" alt="La pagina Home di DaemoxCP Mail: i record DNS che servono al server di posta, col valore attuale e quello atteso" width="900">

</div>

> [!IMPORTANT]
> **DaemoxCP Mail gira su FreeBSD, e solo su FreeBSD 15.1 o successivo.** È costruito attorno al sistema base di
> FreeBSD: `pkg`, `rc.d`, `pf`, `bectl` e i boot environment ZFS, `freebsd-update`, `newsyslog`, `local-unbound`.
> Non gira su Linux, macOS, altri BSD o FreeBSD 14 e precedenti, e non è previsto che ci giri.

---

## Indice

- [Che cos'è](#che-cosè)
- [Che cosa fa](#che-cosa-fa)
- [Screenshot](#screenshot)
- [Requisiti](#requisiti)
- [I servizi della posta](#i-servizi-della-posta)
- [Sicurezza: chi gira da root, e perché](#sicurezza-chi-gira-da-root-e-perché)
- [Che cosa cambia sul tuo server, e come toglierlo](#che-cosa-cambia-sul-tuo-server-e-come-toglierlo)
- [Installazione](#installazione)
- [L'uso di tutti i giorni](#luso-di-tutti-i-giorni)
- [I programmi di posta](#i-programmi-di-posta)
- [Copie di sicurezza](#copie-di-sicurezza)
- [Tenerlo aggiornato](#tenerlo-aggiornato)
- [Riferimento](#riferimento)
- [Se qualcosa non va](#se-qualcosa-non-va)
- [Sostieni il progetto](#sostieni-il-progetto)
- [Autore e licenza](#autore-e-licenza)

---

## Che cos'è

DaemoxCP Mail trasforma un server FreeBSD appena creato in un server di posta completo, e poi lo gestisce da un
pannello web. Installa e configura tutto quello che serve, dal server SMTP alla webmail, con i pacchetti e gli
strumenti di FreeBSD. Poi lo tiene in ordine: record DNS su Cloudflare, certificati, aggiornamenti che non
possono rompere la posta, firewall, ban, diagnostica.

È **nativo**: niente container, niente strato di compatibilità Linux, nessuna copia nascosta di programmi. Ogni
servizio è il pacchetto di FreeBSD, gira sotto `rc.d`, con la configurazione dove FreeBSD se l'aspetta
(`/usr/local/etc`). Ciò che un amministratore che conosce FreeBSD trova diverso da un server fatto a mano è scritto, con il
motivo: [che cosa cambia](#che-cosa-cambia-sul-tuo-server-e-come-toglierlo).

È **prudente**. Il pannello non cambia mai niente che non può controllare, e quando si rifiuta dice perché:

- le configurazioni dei servizi vengono provate prima di essere usate (`postfix check`, `doveconf`, `nginx -t`,
  `pfctl -nf`, `fail2ban-client -t`);
- un aggiornamento dei pacchetti della posta viene provato prima di essere applicato;
- ogni operazione rischiosa tiene una strada per tornare indietro, come boot environment ZFS o come copia del file.

---

## Che cosa fa

**Posta**
- Domini, caselle, alias e inoltri, trasformazioni degli indirizzi.
- `postmaster@` e `abuse@`, a cui le regole della posta (RFC 5321, RFC 2142) vogliono che ogni dominio risponda: la pagina
  *Domini* dice dove mancano e li crea, come alias verso una casella che scegli.
- Indirizzi catch-all, dalla pagina *Alias*. Il catch-all di un dominio prende la posta di ogni indirizzo che non è
  un alias o una casella che riceve, così caselle e alias tengono la loro. Ci arriva anche lo spam mandato a
  indirizzi inventati, e la posta di una casella spenta o che non riceve.
- Password delle caselle salvate come hash BLF-CRYPT, dai quali nessuno può risalire alla password. Una copia che
  l'amministratore può rivedere è una scelta, spenta nelle installazioni nuove: [perché, e come cambiarla](#accesso-e-dati).
- Chi usa la posta cambia la sua password dalla webmail (*Impostazioni* → *Password*), con quella attuale. Il cambio
  passa dal pannello, che la controlla e scrive il nuovo hash. Il plugin `password` di Roundcube
  lo accende il pannello da solo.

- Quote delle caselle, applicate da Dovecot 2.4. Prima di accettare un messaggio Postfix chiede a Dovecot: una casella
  piena risponde `452 4.2.2`, così chi manda tiene il messaggio e riprova per qualche giorno, e non si perde niente se
  intanto si libera spazio. La pagina *Caselle* mostra quanto usa ogni casella. Con Dovecot 2.3 non si applicano, e la
  pagina lo dice: la pagina *Aggiornamenti* porta il server alla 2.4.
- Filtri Sieve, inoltri e risposte automatiche. Il server di posta li controlla uno per uno prima che siano salvati: uno
  che rifiuta non viene salvato, e la finestra dice perché.
- Lo spam va nella Junk. La posta che Rspamd segna come spam (`X-Spam: Yes`) va nella cartella *Junk* della
  casella prima di ogni altra regola: risposte automatiche, inoltri e filtri della casella non la toccano mai. Ogni
  casella ha *Drafts*, *Sent*, *Trash* e *Junk*, segnate come cartelle speciali (RFC 6154): i programmi di posta usano
  quelle invece di crearne di loro.
- Rspamd impara dagli utenti (Dovecot 2.4). Un messaggio spostato o copiato nella *Junk*, da un programma di posta o
  col pulsante *Spam* della webmail, viene imparato come spam; uno tolto dalla *Junk* (non verso il *Trash*) come
  posta buona. Dovecot lascia il messaggio in una cartella di raccolta con l'utente della posta, e la parte root del
  pannello lo consegna al controller di Rspamd ogni minuto e lo cancella: la password del controller non esce mai dai
  segreti di root. Il filtro bayesiano di Rspamd comincia a decidere dopo 200 messaggi per tipo.
- Svuotamento automatico della *Junk* e del *Trash*, casella per casella, spento finché non lo si chiede: mai (il
  predefinito) oppure dopo 7, 14, 30, 60 o 90 giorni, scelto dall'amministratore nella finestra della casella o
  dall'utente nelle impostazioni della webmail (*Svuotamento automatico*). Dovecot cancella i messaggi che stanno nella
  cartella da più tempo di così. Solo per le emergenze, dalla console del server, da root, da `/home/panel`:
  `java -jar daemoxcp-mail.jar --empty-folders junk|trash|both all|<casella>...` mostra quanti messaggi cancella e
  chiede di scrivere quel numero prima di svuotare; resta nel registro delle attività.
- Coda di posta da guardare e da gestire; la dimensione massima dei messaggi.
- Una casella che si autentica spedisce solo dai suoi indirizzi: il suo e quelli degli alias che puntano a lei (un
  catch-all dà alla sua casella gli altri indirizzi del dominio). Ogni altro mittente, dello stesso dominio o no, riceve
  `553 5.7.1 … not owned by user`. Anche l'intestazione `From:`: un indirizzo solo, quello della busta o la casella
  stessa, altrimenti Rspamd risponde `554 5.7.1` prima di ogni altro controllo. La posta che arriva dagli altri server
  sulla porta 25 non cambia.
- La posta in uscita controlla DANE (RFC 7672): dove il dominio di destinazione pubblica record TLSA firmati DNSSEC,
  Postfix pretende TLS e un certificato che corrisponda; altrove il TLS resta opportunistico. Il risolutore locale
  (local_unbound) convalida DNSSEC.
- Limiti d'invio per casella: messaggi all'ora, al giorno e destinatari per messaggio. Un'installazione nuova parte
  con i limiti globali (50 all'ora, 500 al giorno). Ogni casella ha il limite globale, un limite suo, oppure nessun
  limite, che il pannello salva solo dopo averne detto il rischio; puoi ricevere un avviso per email quando una casella
  così manda più di un numero che scegli tu. Prima di ogni messaggio che una casella manda dopo essersi autenticata,
  Postfix chiede al pannello. Ogni destinatario conta come un messaggio. Oltre il limite dell'ora o del giorno chi manda
  riceve un rifiuto temporaneo (`450 4.7.1`), con troppi destinatari in un messaggio uno definitivo (`550 5.5.3`);
  tutti e due dicono il perché. La posta in arrivo non si conta, e col pannello fermo la posta passa.
- Statistiche: posta mandata e ricevuta per giorno e per dominio, spam e virus rifiutati da Rspamd, rimbalzi. Il
  pannello le conta dal registro di Postfix ogni minuto (giorni in UTC, solo le sue caselle, tenute 400 giorni); anche
  l'addestramento antispam e i numeri di Rspamd.
- POP3 a scelta (spento all'inizio).

**DNS e certificati**
- Coi domini su Cloudflare un pulsante, **Configura tutto**, scrive i record che servono a ogni dominio:
  - DKIM, SPF e DMARC;
  - MTA-STS (politica, record TXT e certificato);
  - l'autoconfig di Thunderbird e i record SRV.

  Un record SPF, DKIM o DMARC che c'è già non viene mai sovrascritto; quelli di autoconfig, MTA-STS e SRV che dicono
  altro vengono corretti. Il record MX e l'indirizzo del nome della posta li scrivi tu.
- Col DNS altrove, la pagina *DNS* mostra ogni record da scrivere, pronto da copiare, e lo controlla quando c'è.
- Chiavi DKIM ruotate tramite l'API di Cloudflare, con un token dedicato e col minimo dei permessi per ogni account.
- Certificati Let's Encrypt con `acme.sh` (il pacchetto di FreeBSD, che gira col suo utente `acme`), con la
  verifica DNS su Cloudflare, oppure attraverso la porta 80 senza. In tutti e due i casi si rinnovano da soli.
- Profili di configurazione di Apple Mail (Mac, iPhone, iPad) e autoconfig di Thunderbird: i programmi di posta
  si configurano da soli. Provati con Apple Mail su macOS su un server in produzione: il profilo configura l'account, e la
  posta parte e arriva. Anche un iPhone configurato a mano con le impostazioni di [I programmi di posta](#i-programmi-di-posta)
  riceve e spedisce. Su un iPhone vero il profilo firmato risulta verificato, col nome della posta come firmatario.
  Thunderbird non è ancora stato provato con un programma di posta vero. Il profilo è firmato col certificato del server di posta quando è quello di Let's Encrypt, e i
  dispositivi Apple lo mostrano come verificato; prima non è firmato, risulta non verificato e si installa lo stesso.
  La finestra dice quale dei due.

**Sicurezza**
- Accesso senza password: **passkey** (WebAuthn), codici monouso via email, o un codice dalla console del server.
- Le operazioni delicate (impostazioni, chiavi, le password delle caselle) chiedono una conferma recente, valida 5 minuti: la
  passkey, un codice via email o un codice dalla console del server (`--access-code`), così un amministratore senza
  passkey su un server che non riesce ancora a spedire posta non resta mai bloccato.
- Amministratori con ruoli, e un registro delle attività.
- Jail di **fail2ban** per Postfix, Dovecot, Roundcube, Rspamd e il pannello stesso, e una per chi ritorna;
  **blocchi a mano per il tempo che scegli**. Un indirizzo bloccato lo rifiutano anche il pannello e la webmail, da
  soli: così un blocco vale anche dietro il proxy di Cloudflare
  ([che cosa fa, che cosa non fa](#chi-resta-fuori-fail2ban-e-i-blocchi-a-mano)).
- Firewall **pf**:
  - tutto chiuso tranne quello che serve;
  - blocco per paese, in IPv4 e in IPv6;
  - la porta del pannello solo dagli indirizzi di Cloudflare, quando il suo nome passa da lì, un elenco che il pannello tiene aggiornato da solo;
  - una scheda con le regole per il firewall del fornitore, calcolate dalle porte e dai nomi veri del server.
- **IPv4, IPv6 o tutte e due**: una scelta in *Impostazioni* che Postfix, Dovecot, la webmail, il sito pubblico sulla
  443 e pf seguono; SSH non cambia mai. Prima di cambiare qualcosa il pannello controlla che il server abbia un
  indirizzo e una rotta predefinita nella famiglia che resta, e dice cosa smetterebbe di funzionare: record DNS,
  Cloudflare, la posta con i server che hanno solo IPv4, la tua stessa connessione al pannello. Finché non scegli,
  non tocca niente.
- **Gli indirizzi del server, con una guida in tutte e due le direzioni** (*Impostazioni*, *Indirizzi del server*): cosa
  ha il server (indirizzo, rotta predefinita, se arriva davvero su internet, i record A/AAAA del nome della posta, il
  DNS inverso di ogni famiglia) e i passi per arrivare a IPv4 e IPv6, solo IPv4 o solo IPv6, e tornare indietro. L'IPv6
  si aggiunge solo se il provider ne ha dato uno (su Hetzner il pannello lo legge da solo), mentre il server gira e
  senza toccare l'IPv4, e resta solo se una prova vera mostra che il server arriva su internet; altrimenti tutto torna
  com'era. La posta passa all'IPv6 solo col DNS inverso IPv6 a posto (Gmail e Microsoft lo pretendono). Un IPv4 che
  funziona il pannello non lo toglie mai: lo toglie il provider (su Hetzner a server spento), poi il pannello pulisce
  quello che resta. Una famiglia che stai usando per arrivare al pannello non si toglie mai, e la configurazione di SSH
  non cambia mai. Con IPv4 e IPv6, un interruttore dice se la posta entra anche in IPv6. Spento (consigliato): la posta
  esce in IPv6 ma entra solo in IPv4, dove spam e attacchi si filtrano meglio. Un nome solo per tutto, quello della
  posta, col suo AAAA e il suo DNS inverso IPv6: chi prova a consegnare in IPv6 riceve subito un rifiuto dal firewall
  del server e consegna in IPv4, senza ritardi. Le configurazioni dei servizi si scrivono una volta e valgono per ogni
  scelta (ascoltano in IPv4 e in IPv6); decide il firewall, comprese le regole del pannello (indirizzi consentiti e
  bloccati, paesi): la famiglia chiusa si rifiuta prima di loro. Cambiare l'interruttore non tocca né il DNS né i
  servizi.
- Separazione dei privilegi: la parte che risponde in rete gira con un utente senza privilegi (vedi
  [Sicurezza](#sicurezza-chi-gira-da-root-e-perché)).

**Sistema**
- **Aggiornamenti** di FreeBSD (`freebsd-update`) e dei pacchetti (`pkg`):
  - i pacchetti della posta sono bloccati, così che `pkg upgrade` non li possa rompere;
  - il pannello li aggiorna uno alla volta, con i controlli, e solo dal ramo che scegli (`quarterly` o `latest`).
- **Diagnostica**: *Controlla tutto* legge l'intero server e mette prima ciò che va guardato, ognuno col suo
  passo successivo. Fra i controlli:
  - la porta 25 in uscita;
  - il DNS inverso;
  - ogni servizio e ogni certificato;
  - l'elenco degli indirizzi di Cloudflare.
- Registri, percorsi di sistema, utenti dei servizi, riavvii programmati, rapporti periodici via email.
- **Il rapporto periodico** (*Impostazioni*): prima quello che c'è da fare, in ordine di urgenza, poi lo stato del
  server. Parte ogni giorno, ogni lunedì o il primo del mese, all'ora che scegli nell'ora del server, da una casella
  vera del dominio del pannello (un pulsante crea `no-reply@`), attraverso Postfix, quindi firmato con DKIM come
  ogni altra posta. Se in quel momento il pannello era spento, parte una volta appena torna. Un errore si riprova
  sei ore dopo, un rimbalzo al prossimo appuntamento. *Invia adesso una prova* gira sul server e la pagina la segue,
  senza spostare la pianificazione. Un controllo delle vulnerabilità che non è riuscito, o un certificato che non si
  è potuto leggere, sono una riga del rapporto, mai «Tutto a posto».
- Interfaccia in **italiano e inglese** (un'altra lingua è un file in più: vedi [Lingue](#lingue)), tema chiaro e
  scuro, usabile dal telefono.

**Che cosa non fa**
- **Non è un groupware**: niente calendari, niente rubriche condivise, niente ActiveSync. La webmail ha i contatti di ogni persona.
- **Non riscrive il mittente di un messaggio inoltrato** (SRS), e non aggiunge ARC. Un messaggio inoltrato a un altro fornitore
  parte con l'indirizzo del primo mittente: lì l'SPF fallisce, e solo la firma DKIM, se c'è ed è intera, dice che è autentico. Una
  parte della posta inoltrata può finire nello spam o essere rifiutata. Una casella con una copia è più sicura di un inoltro.
- **Non parla un TLS più vecchio di 1.2**, su nessuna porta. Un server che ha solo 1.0 consegna senza cifratura, sulla porta 25,
  come la posta ha sempre permesso; un programma di posta che ha solo 1.0 non entra.
- **Non riavvia Rspamd da solo quando si ferma.** Che cosa fa intanto la posta è
  [una tua scelta](#se-il-filtro-antispam-si-ferma): aspetta, oppure passa senza controllo. La pagina *Diagnostica* e il
  rapporto dicono che Rspamd è fermo.
- **Gestisce un server solo**: niente cluster, niente rivenditori, niente account per i clienti.
- **Non è ancora nei ports di FreeBSD**: arriva dalle release di questo repository, firmate. `pkg` non lo conosce, e non c'è una
  pagina di manuale.
- **Non fa la copia di sicurezza del server**: [Copie di sicurezza](#copie-di-sicurezza) dice che cosa salvare e come rimetterlo.

---

## Screenshot

<table>
<tr>
<td width="50%"><img src="docs/screenshots/it/login.png" alt="Pagina di accesso: passkey, un codice via email, o un codice dalla console del server"><br><sub>Accesso: una passkey, un codice via email, o un codice dalla console del server. Nessuna password.</sub></td>
<td width="50%"><img src="docs/screenshots/it/mailboxes.png" alt="Pagina delle caselle con la finestra della configurazione dei client di una casella, scheda iPhone/Mac, col profilo di Apple Mail per primo"><br><sub>Caselle: la configurazione dei client di una casella, col profilo di Apple Mail per primo.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/it/dns.png" alt="Pagina DNS: Configura tutto e la sequenza di MTA-STS"><br><sub>DNS: un pulsante scrive i record su Cloudflare; MTA-STS nell'ordine giusto.</sub></td>
<td><img src="docs/screenshots/it/security.png" alt="Pagina Fail2ban: gli indirizzi bloccati adesso, un blocco a mano, che cosa chiude un blocco e lo stato di fail2ban"><br><sub>Fail2ban: chi è bloccato e fino a quando, un blocco a mano, e che cosa chiude un blocco.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/it/updates.png" alt="Pagina Aggiornamenti: FreeBSD, pacchetti, riavvio, ramo dei pacchetti"><br><sub>Aggiornamenti: FreeBSD, pacchetti e riavvio, in ordine, con la protezione.</sub></td>
<td><img src="docs/screenshots/it/domains.png" alt="Pagina dei domini di posta"><br><sub>Domini, con caselle, alias e stato del DKIM.</sub></td>
</tr>
<tr>
<td><img src="docs/screenshots/it/home-dark.png" alt="La pagina Home col tema scuro"><br><sub>Tema scuro.</sub></td>
<td align="center"><img src="docs/screenshots/it/mobile-home.png" alt="La pagina Home sul telefono" width="260"><br><sub>Sul telefono.</sub></td>
</tr>
</table>

<sub>Screenshot da un server di prova con domini di prova (`*.test`). Gli indirizzi sono quelli riservati alla
documentazione (`203.0.113.0/24`, `2001:db8::/32`).</sub>

---

## Requisiti

| Cosa | Serve |
|---|---|
| Sistema operativo | **FreeBSD 15.1-RELEASE o successivo**. Nient'altro. FreeBSD 15.0 è arrivato a fine vita il 30 settembre 2026 e non riceve più correzioni di sicurezza. Nell'installatore di FreeBSD scegli **Distribution Sets**: su un sistema base installato come *Packages* (pkgbase) il pannello funziona, ma gli aggiornamenti di FreeBSD li installi tu. |
| Processore | **amd64** o **arm64**. Provato solo su arm64, su Hetzner Cloud e su una macchina di prova. |
| File system | **ZFS**, per gli ambienti di avvio (boot environment): installazione, aggiornamenti e passaggi del pannello tengono una strada per tornare indietro con `bectl`. |
| Memoria | **4 GB di RAM**. Misurato su un server in uso: ClamAV 1–1,3 GB, i due processi Java del pannello circa 0,5 GB, MySQL 0,1–0,5 GB; 2,5–3 GB in tutto. |
| Disco | almeno 20 GB, più la posta. |
| Rete | un indirizzo IPv4 pubblico, uno IPv6 pubblico, o tutti e due (con solo IPv6 la posta con i tanti server che hanno ancora solo IPv4 non passa), con un DNS inverso che puoi impostare, e la porta 25 in uscita aperta (molti fornitori la chiudono sugli account nuovi). |
| Accesso | root via SSH con una chiave. **Il pannello non cambia mai la configurazione di SSH.** |
| DNS | i tuoi domini di posta, ovunque tieni il loro DNS. **Cloudflare è consigliato, non obbligatorio** (basta il piano gratuito): lì, con un token API limitato a quelle zone, il pannello scrive i record da solo. [Senza Cloudflare](#senza-cloudflare) dice che cosa cambia. |
| Java | OpenJDK 25 (`pkg install openjdk25`). |
| Nomi | tre nomi: uno per la posta, uno per la webmail, uno per il pannello ([dettagli](#cosa-serve-prima-di-cominciare)). |
| Browser | un qualsiasi browser aggiornato. Per le passkey, uno che le supporta: Safari, Chrome, Edge o Firefox. |

DaemoxCP è provato su macchine virtuali in [UTM](https://mac.getutm.app) (open source); il suo autore lo usa su server
Hetzner, dietro Cloudflare. Nessuno dei tre è necessario: va bene qualsiasi server o macchina virtuale con quello che
dice la tabella.

---

## I servizi della posta

Tutti dai pacchetti di FreeBSD, configurati dal pannello, avviati da `rc.d`.

| Programma | Ruolo | In ascolto su |
|---|---|---|
| **Postfix** | SMTP: riceve la posta (25), la prende dai tuoi programmi (465 TLS, 587 STARTTLS), la spedisce | 25, 465, 587 |
| **Dovecot 2.4** | IMAP (143, 993), POP3 a scelta (110, 995), consegna LMTP, Sieve e ManageSieve | 143, 993, 4190 (solo locale) |
| **Rspamd** | antispam, firma DKIM, greylisting, come milter di Postfix | 127.0.0.1:11332–11334 |
| **ClamAV** | antivirus, tramite Rspamd | socket Unix |
| **Redis** | cache e statistiche di Rspamd | socket Unix |
| **MySQL 8.4** | domini, caselle, alias, i dati del pannello | 127.0.0.1:3306 |
| **nginx + PHP-FPM** | la webmail Roundcube sulla 8443, la politica MTA-STS sulla 443 | 8443, 443, 80 |
| **Roundcube** | webmail, con accesso diretto dal pannello | (dietro nginx) |
| **local-unbound** | il risolutore DNS del server: verifica DNSSEC, e le liste contro lo spam (DNSBL) gli rispondono. Da solo, o davanti al DNS che scegli | 127.0.0.1:53 |
| **fail2ban** | ban dai registri della posta e del pannello, dentro pf | — |
| **pf** | il firewall | — |
| **DaemoxCP Mail** | il pannello | 2096 |

---

## Sicurezza: chi gira da root, e perché

Niente gira da root se non è indispensabile, e dove root resta il pannello dice perché, nella pagina
*Diagnostica*, nella scheda *Gli utenti dei servizi*: per ogni servizio, letto dal vivo dai processi in esecuzione,
quali processi girano da root, perché, e i link alla documentazione ufficiale che lo dice (i manuali dei progetti,
le pagine di manuale di FreeBSD, l'avviso di sicurezza di PHP). Avvisa se un processo gira da root senza averne bisogno.

### I processi

Misurati su un server in uso (`ps -ax -o user,command`):

| Servizio | Processo | Utente | Perché |
|---|---|---|---|
| **DaemoxCP Mail** | parte root (`--web`) e il `daemon(8)` dello script rc, che la avvia e ne scrive il registro | `root` | Gestisce la macchina: pacchetti, servizi, firewall, configurazioni, boot environment. **Non apre nessuna porta**, tranne la 80 mentre chiede un certificato a Let's Encrypt senza Cloudflare: risponde alla parte web, e a Postfix per i limiti d'invio, su socket locali. |
| | parte web (`--web-part`) e il suo supervisore `daemon(8)` | `daemoxcp_mail` | Tutto ciò che risponde in rete (porta 2096). Quello che chiede root lo passa alla parte root su `/var/run/daemoxcp-mail/root.sock`. |
| **Postfix** | `master` | `root` | Apre le porte della posta e consegna la posta di sistema. |
| | `smtpd`, `qmgr`, `pickup`, … | `postfix` | Tutto ciò che parla con Internet. |
| **Dovecot** | processo principale, `config`, `log`, `anvil` | `root` | Apre le porte IMAP/POP3, avvia ogni accesso e ogni casella con l'utente giusto; con Dovecot 2.4 `anvil` deve raggiungere il processo di ogni sessione per contare e chiudere le connessioni. |
| | `auth` | `dovecot` | Cerca le password. |
| | accessi | `dovenull` | Il lato di rete prima dell'autenticazione. |
| | consegna (`lmtp`), IMAP, POP3, caselle | `vmail` | La posta. |
| **nginx** | master | `root` | Apre le porte web e legge le chiavi TLS. |
| | worker | `www` | Servono le richieste. |
| **PHP-FPM** | master | `roundcube` | Non esegue pagine: legge la configurazione e avvia il pool. Root serve solo per avviare pool con utenti diversi, e l'unico pool è quello di Roundcube. Un pool tuo con un altro utente vuole di nuovo il master da root: `sysrc -x php_fpm_user`, poi `service php_fpm restart`. |
| | pool `roundcube` | `roundcube` | Le pagine di Roundcube. |
| **fail2ban** | server | `root` | Comanda pf (`/dev/pf` è solo di root) e legge i registri della posta. |
| **Rspamd** | tutti i processi | `rspamd` | |
| **ClamAV** | `clamd`, `freshclam` | `clamav` | |
| **Redis** | `redis-server` | `redis` | |
| **MySQL** | `mysqld` | `mysql` | |
| **local-unbound** | risolutore | `unbound` | |
| **Compilatore Sieve** | `sievec`, quando serve | `sievec` | Compila i filtri degli utenti senza root. |
| **acme.sh** | rinnovi | `acme` | I certificati, senza root. |

### File e permessi

| Percorso | Permessi | Proprietario | Cosa |
|---|---|---|---|
| `/usr/local/etc/daemoxcp-mail/` | `0750` | `root:daemoxcp_mail` | i segreti del pannello |
| `…/root-secrets.properties` | `0600` | `root:wheel` | i segreti della parte root: accesso amministrativo a MySQL, la chiave privata che apre le copie delle password delle caselle, dove si tengono |
| `…/panel-secrets.properties` | `0640` | `root:daemoxcp_mail` | i segreti della parte web, **in sola lettura** per lei: chiavi di cifratura, la sua password di MySQL, la chiave pubblica delle copie, dove si tengono |
| `…/mailbox-password-copies` | `0640` | `root:daemoxcp_mail` | se si tiene una copia leggibile delle password delle caselle: `on` oppure `off` |
| `…/firewall.json` | `0600` | `root:wheel` | lo stato del firewall |
| `/home/panel/` | `0755` | `root:wheel` | la cartella del pannello |
| `/home/panel/daemoxcp-mail.jar` | `0644` | `root:wheel` | il programma: la parte web lo legge, solo root lo cambia |
| `/home/panel/database/` | `0750` | `root:daemoxcp_mail` | la configurazione del pannello (SQLite) |
| `/var/run/daemoxcp-mail/root.sock` | `0660` | `root:daemoxcp_mail` | il canale fra le due parti |
| `/var/run/daemoxcp-mail/web/` | `0750` | `daemoxcp_mail:daemoxcp_mail` | i file pid della parte web, scritti dal suo supervisore |
| `/var/db/daemoxcp-mail/` | `0755` | `root:wheel` | lo stato del pannello, i registri, i file pubblici di MTA-STS |
| `/var/db/daemoxcp-mail/by-hand.json`, `by-hand/` | `0600`, `0700` | `root:wheel` | le impronte di ciò che il pannello ha lasciato in ogni file, e le copie fatte prima di scrivere sopra ai tuoi: [quello che cambi a mano resta](#quello-che-cambi-a-mano-resta) |
| `/var/db/daemoxcp-mail/banned/` | `0711` | `root:wheel` | un file per ogni indirizzo bannato: la parte web e nginx guardano se c'è, l'elenco lo legge solo root |
| `/var/log/daemoxcp-mail-auth.log` | `0640` | `daemoxcp_mail:wheel` | gli accessi, letti da fail2ban |
| `/var/vmail/` | `0770` | `vmail:vmail` | le caselle (Maildir) |
| `/usr/local/etc/postfix/mysql-*.cf` | `0640` | `root:postfix` | le ricerche di Postfix in MySQL |
| `/usr/local/etc/dovecot/conf.d/auth-sql.conf.ext` | `0600` | `root:dovecot` | la ricerca di Dovecot in MySQL |
| `/usr/local/www/roundcube/config/config.inc.php` | `0640` | `root:roundcube` | la configurazione di Roundcube |
| `/usr/local/etc/php-fpm.d/roundcube.conf` | `0640` | `root:roundcube` | il pool della webmail: il master di PHP-FPM lo legge come `roundcube`, solo root lo cambia |
| `/var/run/php-fpm/` | `0750` | `roundcube:roundcube_fpm` | il socket e il file pid di PHP-FPM (`/var/run/php-fpm.pid` è un collegamento lì, per lo script rc) |
| `/var/run/php-fpm/roundcube.sock` | `0660` | `roundcube:roundcube_fpm` | lo usano solo nginx e Roundcube: nel gruppo `roundcube_fpm` il pannello mette solo `roundcube` e `www` |
| `/var/run/redis/redis.sock` | `0770` | `redis:redis` | Redis, solo per Rspamd |
| `/usr/local/etc/ssl/mail/privkey.pem` | `0600` | `root:wheel` | la chiave del certificato della posta |

### Gli utenti di MySQL

Ognuno può fare esattamente il suo lavoro, e niente di più.

| Utente | Può |
|---|---|
| `daemoxcp_mail` | la parte root del pannello: il database `daemoxcp_mail`. |
| `daemoxcp_mail_web` | la parte web: **solo `EXECUTE`** su un insieme fisso di procedure. Non può leggere né scrivere una tabella direttamente. |
| `daemoxcp_mail_routines` | proprietario di quelle procedure; **bloccato** (`ACCOUNT LOCK`), con una password scritta da nessuna parte. |
| `daemoxcp_mail_postfix` | Postfix: `SELECT` sulle poche colonne che leggono le sue mappe (domini, caselle, alias). |
| `daemoxcp_mail_dovecot` | Dovecot: `SELECT` sulle colonne delle caselle che legge la sua ricerca delle password. |
| `roundcube` | Roundcube: solo il suo database `roundcubemail`. |

### Accesso e dati

- **Nessuna password per gli amministratori.** Si entra con:
  - una **passkey** (WebAuthn, con verifica dell'utente);
  - un **codice di 6 cifre** via email, valido 10 minuti, con 5 tentativi; si salva solo il suo HMAC;
  - un **codice di 12 cifre** dalla console del server.
- **Nessuna enumerazione degli account.** Chiedere un codice dà la stessa risposta che l'indirizzo esista o no.
- **Sessioni.**
  - Stanno in MySQL come HMAC-SHA256 del loro token, con una chiave che esiste solo nella memoria del pannello.
  - Il cookie ha il prefisso `__Host-` ed è `Secure`, `HttpOnly`, `SameSite=Strict`.
  - Scadono dopo 30 minuti di inattività e comunque dopo 12 ore, e si possono revocare.
  - Un riavvio del pannello chiude tutte le sessioni, perché la chiave cambia: si rientra tutti.
  - Ogni richiesta che cambia qualcosa porta un token CSRF.
- **Le email degli amministratori** sono cifrate con AES-256-GCM e cercate tramite un blind index (HMAC-SHA256).
  Le chiavi stanno fuori dal database.
- **Le password delle caselle** sono salvate come hash BLF-CRYPT, la forma che legge Dovecot. Dall'hash nessuno può risalire
  alla password, nemmeno root.

  **Una copia leggibile è una tua scelta**, nelle *Impostazioni*. Un'installazione nuova non ne tiene. Un server aggiornato da
  una versione in cui la scelta non c'era continua a tenerle, finché non decidi tu.

  | | Senza copie | Con le copie |
  |---|---|---|
  | Una password nuova | si vede una volta, quando la imposti | si può rivedere, con *Rivela* nella pagina *Caselle* |
  | Una password persa | si sostituisce con una nuova | si rilegge |
  | Chi può leggere le password | nessuno | un amministratore che può gestire le caselle, e chi diventa root sul server |
  | Che cosa dà la webmail al pannello a ogni accesso | niente | la password, solo quando la copia manca o è vecchia, dentro il server |

  La posta, la webmail e l'apertura di una casella dal pannello funzionano allo stesso modo con e senza.

  - **Come si tiene una copia**: cifrata password per password con una chiave AES-256-GCM nuova, a sua volta avvolta con
    RSA-OAEP 3072 nella chiave pubblica della parte root. Chi prendesse il controllo della parte web non potrebbe leggere le
    copie; vedrebbe le password scritte da quel momento sulle pagine del pannello, e questo vale anche senza copie.
  - **Che cosa fa spegnerla**: cancella ogni copia da MySQL e le chiavi dal server. Non si può annullare. Non tocca gli
    snapshot, i boot environment e i backup fatti prima: una copia si può ancora leggere da uno che contiene sia il database sia
    `/usr/local/etc/daemoxcp-mail/`, oppure con una chiave che hai esportato.
  - **Dove è scritta**: una parola, `on` (sì) oppure `off` (no), in `/usr/local/etc/daemoxcp-mail/mailbox-password-copies`.
    Senza quel file le copie si tengono.
  - **Dal terminale, senza il pannello**, come root:

  ```sh
  cat /usr/local/etc/daemoxcp-mail/mailbox-password-copies             # la scelta
  grep -c '^vault_' /usr/local/etc/daemoxcp-mail/root-secrets.properties   # 0: nessuna chiave che apre una copia
  echo off > /usr/local/etc/daemoxcp-mail/mailbox-password-copies      # per cambiarla, poi si riavvia il pannello
  service daemoxcp_mail restart
  ```
- **Un amministratore può aprire una casella** dal pannello, senza la sua password (*Apri la webmail*), se il suo ruolo lo
  permette. Resta scritto nel registro delle attività, `MAILBOX_OPENED_BY_ADMINISTRATOR`, con chi e quando; così anche una password
  mostrata.
- **Le risposte del pannello** portano:
  - una Content-Security-Policy stretta: niente script in linea, ogni file servito dal pannello stesso, nessuna CDN;
  - HSTS, `nosniff`, `frame-ancestors 'none'`.
- Il pannello risponde **solo al suo nome**: raggiunto con l'indirizzo IP o con un altro nome risponde
  `421 Misdirected Request`.

### Rete

- **pf**: in ingresso tutto chiuso tranne SSH, sulle porte che usa sshd, le porte della posta e quelle web. La
  configurazione di SSH non cambia mai. Una cosa da sapere: un indirizzo bloccato perché tira a indovinare (tre blocchi in
  un giorno, oppure cinque accessi sbagliati al pannello) resta fuori da ogni porta finché il blocco non finisce; se fra
  le porte c'è anche quella di SSH lo [scegli tu](#chi-resta-fuori-fail2ban-e-i-blocchi-a-mano).
- **Cloudflare (consigliato)**: il pannello (2096) e la webmail (8443) raggiunti attraverso il proxy di Cloudflare, e il
  firewall del fornitore che ci fa arrivare solo gli indirizzi di Cloudflare. La pagina *Firewall* ha l'elenco pronto da
  incollare.
- **Solo i tuoi indirizzi (consigliato)**: una regola personalizzata di Cloudflare blocca ogni indirizzo tranne i
  tuoi sul nome del pannello (passo 2 dell'installazione), così nessun altro vede nemmeno la sua pagina di accesso.
- **Gli indirizzi di Cloudflare, sempre aggiornati.** Il pannello usa gli indirizzi di Cloudflare due volte: per
  credere all'indirizzo vero di chi visita (`CF-Connecting-IP`) solo quando il collegamento arriva da Cloudflare, e
  nel pf. Una volta al giorno, dieci minuti dopo l'avvio e poi ogni giorno, scarica
  <https://www.cloudflare.com/ips-v4> e <https://www.cloudflare.com/ips-v6>, li confronta con l'elenco in uso,
  aggiunge gli intervalli nuovi e toglie quelli spariti. *Diagnostica* › *Chi il pannello riconosce come Cloudflare*
  mostra l'elenco, l'ultimo controllo e cosa ha cambiato, e *Controlla ora* lo fa subito. Un elenco di chi merita
  fiducia non deve cambiare per una risposta qualunque, quindi un elenco nuovo si prende solo se tutti e due gli
  scaricamenti hanno risposto bene, ogni riga è un intervallo valido non più largo di un `/10` (IPv4) o di un `/16`
  (IPv6), e nessuna famiglia perde più di metà dei suoi intervalli in una volta. Altrimenti l'elenco resta com'è, e la
  pagina e il rapporto periodico dicono perché. Quando l'unico motivo è che sparirebbe più di metà di una famiglia (un
  giorno Cloudflare potrebbe farlo davvero), la scheda mostra cosa aggiungono e tolgono gli elenchi nuovi, e *Prendi
  gli elenchi nuovi* li prende dopo che hai confermato chi sei. La regola nel firewall del fornitore è tua e resta a
  mano (passo 1 dell'installazione).
- **La porta del pannello solo da Cloudflare.** Quando il nome del pannello passa dal proxy di Cloudflare (si risolve
  solo in indirizzi di Cloudflare), il pf fa entrare la 2096 solo dagli indirizzi di Cloudflare, una tabella che
  l'aggiornamento qui sopra rinfresca subito senza ricaricare il resto del pf. Così chi conosce l'indirizzo del
  server non arriva al pannello direttamente, anche se mancasse la regola del fornitore. La regola segue la scelta
  IPv4/IPv6 come gli altri servizi, e gli indirizzi dell'elenco dei permessi della pagina *Firewall* entrano comunque.
  Dove il nome non passa da Cloudflare non cambia niente, così nessun pannello resta irraggiungibile; se per un
  momento il nome non si risolve (subito dopo un riavvio), il pf tiene quello che ha. Per far entrare di nuovo ogni
  indirizzo (un nome che è cambiato, il proxy di Cloudflare spento), dal terminale del server, da root:

  ```bash
  cd /home/panel && java -jar daemoxcp-mail.jar --panel-port everyone
  ```

  Riscrive subito il pf, col pannello acceso o spento. Entra nel pannello, sistema quello che serve, poi riaccendila,
  dal terminale o dall'interruttore in *Diagnostica* › *Chi il pannello riconosce come Cloudflare*:

  ```bash
  cd /home/panel && java -jar daemoxcp-mail.jar --panel-port cloudflare
  ```
- **fail2ban** legge, insieme ai registri della posta e a quello della webmail, il registro degli accessi del pannello,
  `/var/log/daemoxcp-mail-auth.log`.
- **Dietro il proxy di Cloudflare** pf vede solo gli indirizzi di Cloudflare, quindi non può fermare un visitatore
  bannato. Lo fanno il pannello e la webmail: prendono l'indirizzo vero del visitatore dall'intestazione
  `CF-Connecting-IP`, creduta solo quando la connessione arriva dagli intervalli pubblicati da Cloudflare, e a uno bannato
  rispondono 403. Per la webmail gli intervalli sono in `/usr/local/etc/nginx/daemoxcp-mail-realip.conf`, che scrive il
  pannello.

### Chi resta fuori: fail2ban e i blocchi a mano

La pagina *Fail2ban* dice chi è bloccato, da chi e fino a quando, e ti fa scegliere.

Che cosa fa:

- **Blocca da sola**, con fail2ban, chi sbaglia troppe volte una password o un accesso. Ogni jail ha il suo registro e le
  sue porte: quelle di Postfix e Dovecot chiudono le porte della posta, quella di Roundcube la webmail, quelle
  dell'accesso al pannello e dei blocchi ripetuti ogni porta TCP, con SSH dentro o fuori come scegli tu. Quanti tentativi, entro quanto tempo e
  fuori per quanto li cambi tu, jail per jail, e così gli indirizzi che una jail non blocca mai.
- **Blocca un indirizzo che scegli tu, per il tempo che scegli tu**: da un minuto a 365 giorni, o per sempre; un indirizzo
  IPv4 o IPv6, o una rete. Vale subito, chiude ogni servizio, con la stessa scelta per SSH, chiude i collegamenti che l'indirizzo ha aperti, e
  finisce da solo, entro mezzo minuto dalla sua ora. Il tempo si può cambiare, e il blocco togliere, quando vuoi. Un
  blocco a mano funziona anche con fail2ban fermo.
- Fa rifiutare un indirizzo bloccato **anche al pannello e alla webmail, per conto loro**: dietro il proxy di Cloudflare
  `pf` vede solo gli indirizzi di Cloudflare. Di un indirizzo IPv6 rifiutano tutta la rete `/64`, che è quella che ha
  una sola linea.
- **Su SSH fa scegliere te**, in *Che cosa chiude un blocco*. In un'installazione nuova i blocchi lo lasciano fuori: una
  password sbagliata qualche volta non ti chiude mai fuori dal tuo server, e a proteggere SSH ci sono le sue chiavi.
  Chiudere anche lui tiene un indirizzo bloccato lontano anche da lì, ma se quell'indirizzo è il tuo rientri solo da un
  altro, o dalla console del fornitore. Un server che viene dalle versioni fino alla 1.0.9 tiene quello che aveva: SSH
  chiuso anche lui, finché non scegli. Di SSH stesso il pannello non cambia niente.
- Rifiuta di bloccare quello che chiuderebbe fuori te o tutti: l'indirizzo da cui sei collegato, quelli del server,
  quelli di Cloudflare, quelli che le jail non bloccano mai, quelli che non sono di nessun visitatore (`127.0.0.0/8`, il
  collegamento locale, il multicast), e le reti più grandi di `/16` (IPv4) o `/32` (IPv6).
- Scrive ogni blocco a mano, e la sua fine, nel registro delle attività, con chi l'ha fatto.

Che cosa non fa:

- Non ferma la posta che qualcuno ti manda **da un altro server**: quella posta arriva dall'indirizzo dell'altro server.
  Per la posta che arriva ci sono Rspamd e i filtri.
- Non tiene fuori nessuno dagli **indirizzi pubblici sulla 443** (autoconfig, MTA-STS) quando stanno dietro il proxy di
  Cloudflare: contengono solo quello che un programma o un server di posta deve sapere.
- Non ferma chi cambia indirizzo a ogni tentativo. A proteggere una casella è la sua password, e il pannello il fatto
  che non ci sono password da indovinare: ci sono le passkey, e codici con il loro limite di tentativi.
- Col pannello fermo, un blocco a mano non finisce finché il pannello non riparte.

Come è fatto: i blocchi a mano sono righe di `/var/db/daemoxcp-mail/permaban.list`, che `/etc/pf.conf` carica nella sua
tabella `<permaban>`; i ban "per sempre" delle versioni fino alla 1.0.9 sono nello stesso file, e restano. Il file lo
puoi modificare anche tu: la pagina riscrive solo la riga che cambia, e una riga che non è un blocco che il pannello può
fare non blocca nessuno: diventa un commento. La scelta su SSH sta nella riga `action` di `[daemoxcp-mail-auth]`, in
`/usr/local/etc/fail2ban/jail.local`: `port="0:65535"` è ogni porta, `port="1:21,23:65535"` ogni porta tranne la 22. La jail dei
blocchi ripetuti, `recidive` in `jail.d/mail.local`, e le regole di `<permaban>` in `/etc/pf.conf` la seguono. Una riga scritta
da te in un altro modo resta com'è, e la pagina lo dice.

Le stesse cose dal terminale del server, da root (`198.51.100.7` è un esempio):

```bash
fail2ban-client status                                    # le jail
fail2ban-client get postfix-auth banip --with-time        # chi ha bloccato una di loro, fino a quando
fail2ban-client unban 198.51.100.7                        # toglie i blocchi di fail2ban a un indirizzo
cat /var/db/daemoxcp-mail/permaban.list                   # i blocchi a mano
sed -i '' -E '/^198\.51\.100\.7( |$)/d' /var/db/daemoxcp-mail/permaban.list   # ne toglie uno, entro mezzo minuto
pfctl -t permaban -T show                                 # quali di loro blocca adesso pf
grep '^action' /usr/local/etc/fail2ban/jail.local         # le porte che chiude la jail del pannello: SSH dentro o fuori
grep permaban /etc/pf.conf                                # lo stesso, per i blocchi a mano
```

### Segnalare una vulnerabilità

In privato, mai in una issue pubblica: come, in [SECURITY.it.md](SECURITY.it.md).

---

## Che cosa cambia sul tuo server, e come toglierlo

### Che cosa cambia

Il pannello usa i pacchetti di FreeBSD e ne scrive la configurazione. Qui c'è tutto quello che tocca, e quando. Vuole un
server tutto suo: su uno che fa già qualcos'altro, leggi qui prima di installare.

Su un server così l'installazione prima guarda, e finché non ha guardato non cambia niente. Si ferma quando un altro
programma occupa una porta che le serve (25, 143, 443, 465, 587, 993, 3306 o quella della webmail), quando FreeBSD dovrebbe
togliere pacchetti che ci sono già (un altro PHP, o MariaDB), o quando c'è un MySQL in cui non può entrare. Dice per nome le
configurazioni scritte da altri e i domini che hanno posta, e chiede prima di cancellarli.

| Quando | Che cosa cambia |
|---|---|
| **Si apre il menu del terminale** | niente del server: solo cartelle del pannello, `/var/db/daemoxcp-mail/`, `/usr/local/etc/daemoxcp-mail/` (le password e le chiavi) e `/var/log/daemoxcp-mail/`, oltre ai suoi file accanto al jar |
| **Parte il pannello**, la prima volta | due utenti senza password e senza shell, `daemoxcp_mail` per le pagine e `sievec` per i filtri della posta; il programma degli aggiornamenti `/usr/local/sbin/daemoxcp-mail-update` |
| **Menu, 1** | il fuso orario, `ntpd` in `/etc/rc.conf`, il DNS: ognuno solo se lo cambi. Per il DNS, `local_unbound_enable`, `local_unbound_forwarders` e `local_unbound_tls` in `/etc/rc.conf`, e i file della tabella qui sotto |
| **Menu, 2** | solo le impostazioni del pannello: il suo nome e il suo certificato, quelli della webmail, e chi è il primo amministratore |
| **Menu, 3** | il server di posta. **Quello che c'era viene cancellato**, dopo averlo chiesto: la configurazione di Postfix, Dovecot e Rspamd, il certificato del server di posta, la posta in `/var/vmail/`, e le tabelle del pannello in MySQL (domini, caselle, alias, filtri, amministratori, impostazioni, registro delle attività); la configurazione di nginx, PHP e Roundcube viene riscritta. La configurazione di prima viene copiata in `/var/db/daemoxcp-mail/config-before-install-<data>.tar.gz`, che legge solo root (contiene password e chiavi). Di un file che è un collegamento a uno tuo, viene sostituito solo il collegamento. Prima, su ZFS, viene fatta una copia di tutto il sistema, e la manutenzione del menu torna a quella. I pacchetti postfix-mysql, dovecot, rspamd, redis, clamav, mysql84-server, nginx, PHP, roundcube, fail2ban e bind-tools, con la loro configurazione e i loro utenti; `vmail` (numero 5000: se lo ha già un altro utente, l'installazione si ferma prima di toccare qualunque cosa), il proprietario della posta, e `roundcube`, per la webmail, anche loro senza password e senza shell. Il sendmail di FreeBSD viene spento, e i messaggi del sistema passano da Postfix. Il server ha un suo risolutore DNS, `local_unbound`. Il firewall `pf`, solo se sul server non c'è un `/etc/pf.conf`: SSH resta aperto com'era, poi la posta, la 80, la 443, la webmail e il pannello; prima di installare, il menu dice quali programmi già in ascolto resterebbero chiusi fuori. Un `pf.conf` tuo resta com'è, `pf` non viene acceso, e il controllo nomina le righe di cui il pannello avrebbe bisogno |
| **Menu, 4** | il servizio `/usr/local/etc/rc.d/daemoxcp_mail`, e `daemoxcp_mail_enable="YES"` in `/etc/rc.conf` |
| ***Certificati SSL***, la prima richiesta a Let's Encrypt | il pacchetto acme.sh, con il suo utente `acme` |
| ***Diagnostica***, «Avvio automatico» | lo stesso servizio, per un pannello installato prima che lo facesse il menu |
| **Ogni casella** | la sua cartella in `/var/vmail/`; nessun utente del sistema |

**Lo stesso, posto per posto.** Un programma che prepara un server deve dire dove mette le mani. Una prova del progetto
legge il codice e fallisce quando nomina un posto del sistema che non è né in questa tabella né nell'elenco, scritto nella prova,
di quelli che il pannello legge soltanto o che crea un pacchetto.

| Dove | Che cosa ci scrive il pannello |
|---|---|
| `/etc/rc.conf` | una riga per ogni servizio che fa partire: `postfix_enable`, `dovecot_enable`, `rspamd_enable`, `redis_enable`, `clamav_clamd_enable`, `clamav_freshclam_enable`, `mysql_enable`, `nginx_enable`, `php_fpm_enable`, `fail2ban_enable`, `pf_enable`, `local_unbound_enable` (con `local_unbound_forwarders` e `local_unbound_tls` quando scegli un DNS), `daemoxcp_mail_enable`; gli utenti di Rspamd e di PHP; le quattro righe di sendmail a `NO`; `syslogd_flags="-ss"`, così il registro di sistema non prende niente dalla rete; per l'orologio `ntpd_enable` e `ntpd_sync_on_start`; gli indirizzi del server, solo se li cambi dalle *Impostazioni*. Un'impostazione che tieni in `/etc/rc.conf.local` viene cambiata lì: lo fa `sysrc` |
| `/etc/pf.conf`, `/etc/pf.anchors/panel-fw.conf` | il file intero, quando non c'è; poi tiene aggiornato quello che ha scritto. Quando il pannello accende `pf`, o mette regole che chiudono dove non ce n'erano, le connessioni aperte in quel momento vengono chiuse, come fa `tcpdrop`, e i programmi le riaprono; le sessioni SSH verso questo server continuano. Le regole che sono tue non le accende mai da solo. Se cambi una regola il file è tuo: il pannello non lo tocca più, e lo dice. Gli ultimi dieci che ha sostituito restano lì accanto, `pf.conf.bak.<numero>`; mentre l'installazione ne scrive uno nuovo si chiama `/etc/pf.conf.daemoxcp-new`, finché `pf` non l'ha accettato. Il secondo file contiene le regole della pagina *Firewall* (paesi, indirizzi ammessi e bloccati). Per le tue regole c'è `/etc/pf.conf.local`: vedi [più sotto](#le-tue-regole-del-firewall) |
| `/etc/sysctl.conf` | `net.pf.request_maxcount`, solo quando gli elenchi di un paese hanno bisogno di più di quello che c'è. Una riga tua resta, come commento, sopra quella nuova |
| `/boot/loader.conf` | `pf_load="YES"`, solo quando fai accendere `pf` dalla pagina *Fail2ban* e il suo modulo del kernel non era caricato |
| `/etc/periodic.conf` | i controlli giornalieri di sendmail, spenti |
| `/etc/aliases`, `/etc/mail/aliases` | creato quando non c'è; la riga `root:` cambia solo quando scegli nel pannello dove va la posta di root. Poi la forma compilata, `/etc/aliases.db` |
| `/usr/local/etc/mail/mailer.conf` | i programmi del server che mandano posta usano Postfix; il file che c'era resta lì accanto |
| `/etc/passwd` e `/etc/group`, con `pw` | `daemoxcp_mail`, `sievec`, `vmail` (numero 5000), `roundcube`, `acme` con Let's Encrypt; il gruppo `roundcube_fpm`; `rspamd` entra nei gruppi di Redis e di ClamAV. Nessuno degli utenti nuovi ha una password o una shell |
| `/etc/localtime`, `/etc/resolvconf.conf`, `/etc/resolv.conf` | il fuso orario, solo quando lo cambi; il DNS, quando lo cambi (menu, opzione 1, o la pagina *Diagnostica*) e all'installazione (opzione 3), che prepara il risolutore del server se non ne hai scelto uno. Quando lo cambi tu, i file di prima restano accanto, col nome `.before-daemoxcp` |
| `/etc/dhclient.conf` | solo una riga che ci scriveva il menu di una versione di prima, e che teneva fuori i server DNS della rete: viene tolta quando scegli un DNS |
| `/var/db/pkg/.daemoxcp-catalogs` | gli elenchi dei pacchetti di prima, messi da parte mentre si scaricano quelli di un altro ramo; alla fine va via |
| `/var/cache/pkg/` | quello che pkg ha scaricato. pkg lo tiene per sempre; una volta al giorno il pannello gli fa togliere le versioni che un'altra ha sostituito (`pkg clean`) |
| `/var/unbound/` | la configurazione di `local_unbound`, il risolutore di FreeBSD |
| `/usr/local/etc/unbound/` | non ci scrive niente: toglie solo le copie di `unbound.conf` lasciate da una versione precedente del pannello, tranne le ultime dieci |
| `/usr/local/etc/postfix/` | `main.cf` e `master.cf`, scritti da capo; i file `mysql-…`, con cui trova domini e caselle. In `/var/spool/postfix/private/`, i socket con cui Postfix chiede a Dovecot e al pannello |
| `/usr/local/etc/dovecot/` | tutta la configurazione, scritta da capo |
| `/usr/local/etc/rspamd/` | `local.d/`, `override.d/` e `lua.local.d/`: ciò che il pacchetto di FreeBSD lascia alle impostazioni proprie |
| `/usr/local/etc/redis.conf`, `/usr/local/etc/clamd.conf` | poche righe in fondo: rispondono solo su un socket locale |
| `/usr/local/etc/mysql/`, `/var/db/mysql/` | `my.cnf`; i dati di MySQL, con i database `daemoxcp_mail` (del pannello) e `roundcubemail` (della webmail), e un utente per ogni programma che li legge |
| `/usr/local/etc/nginx/` | `nginx.conf`, `sites-enabled/`, `conf.d/` e i file che si chiamano `daemoxcp-mail…` |
| `/usr/local/etc/php.ini`, `/usr/local/etc/php-fpm.conf`, `/usr/local/etc/php-fpm.d/` | il PHP della webmail; il pool del pacchetto, `www.conf`, viene messo da parte, perché non servirebbe a nessuno |
| `/usr/local/www/roundcube/` | la configurazione della webmail e, dentro, il plugin del pannello |
| `/usr/local/etc/fail2ban/` | `jail.local`, `jail.d/`, `filter.d/`, `action.d/`: le jail della posta, della webmail e del pannello |
| `/usr/local/etc/ssl/` | `mail/` e `roundcube/`: i certificati e le loro chiavi. `/usr/local/etc/mail/dkim/` contiene le chiavi DKIM dei server installati molto tempo fa, e anche `/usr/local/etc/mail/mysql_password` era loro: segue la password, non lo legge nessuno |
| `/usr/local/etc/newsyslog.conf.d/` | i file che si chiamano `daemoxcp-mail-…`: la rotazione dei registri di nginx, di fail2ban, di acme.sh e degli accessi al pannello; `roundcube.conf` e `php-errors.conf`, quella della webmail e del suo PHP |
| `/usr/local/etc/pkg/repos/zz-panel-branch.conf` | solo se cambi il ramo dei pacchetti (`quarterly` o `latest`) dalla pagina *Aggiornamenti* |
| `/usr/local/etc/rc.d/`, `/usr/local/sbin/`, `/usr/local/libexec/daemoxcp-mail/` | il servizio `daemoxcp_mail`; il programma `daemoxcp-mail-update`; i piccoli programmi che chiamano fail2ban, nginx e Dovecot |
| `/usr/local/etc/daemoxcp-mail/` | le password e le chiavi del pannello: di root, e solo ciò che le serve per la parte che risponde sulla rete |
| `/home/panel/` | il pannello: [Dove stanno le cose](#dove-stanno-le-cose) |
| `/var/vmail/`, `/var/mail/` | la posta; e `sieve/`, i filtri che scrive il pannello. `/var/mail/` riceve lo sticky bit, così nessuno può prendere il posto di quella cartella |
| `/var/db/daemoxcp-mail/` | lo stato del pannello e i suoi registri, `panel.log` e `panel-web.log`, che mette da parte da solo oltre i 10 MB. `/var/db/acme/` è di acme.sh, `/var/db/rspamd/` contiene le chiavi DKIM; `/var/db/daemoxcp-mail-maintenance-locks` dura quanto un lavoro sui pacchetti |
| `/var/spool/daemoxcp-learn/` | i messaggi che le persone hanno spostato in *Junk* o tolto da lì, per un minuto, finché Rspamd non ha imparato |
| `/var/log/` | `daemoxcp-mail/` (le installazioni), `daemoxcp-mail-auth.log` (gli accessi, giusti e sbagliati), `php_errors.log` (il PHP della webmail). `/var/log/nginx/` diventa di root, `/var/log/rspamd/` di Rspamd. ClamAV, Redis, fail2ban e PHP-FPM ci scrivono i loro |
| `/root/.ssh/` | solo se aggiungi o togli tu una chiave di root, dalle *Impostazioni* |
| I pacchetti | quelli della posta sono bloccati (`pkg lock`), così un `pkg upgrade` scritto a mano non può romperla: la pagina *Aggiornamenti* li sblocca, li aggiorna uno per volta e li blocca di nuovo. Li elenca `/var/db/daemoxcp-mail/locked-packages.txt`, che dice anche come sbloccarli |
| I boot environment | uno prima dell'installazione, e prima di ogni aggiornamento del server o del pannello: li mostra `bectl list`. Dentro ci sono anche la posta e MySQL: [come tornare indietro](#il-menu-del-terminale) senza perdere posta |

**Non cambia mai** la configurazione di SSH (la porta, il modo di entrare), gli altri utenti e le loro cartelle, le regole
di un `pf.conf` che non è il suo (la pagina *Fail2ban* mette sopra le sue regole le righe che servono ai blocchi, solo se glielo chiedi), e i pacchetti e i servizi che non sono in questa tabella. Le chiavi SSH di
root cambiano solo quando ne aggiungi o ne togli una tu, in *Impostazioni*, *Chiavi SSH di root*.

### Quello che cambi a mano resta

Il server è FreeBSD, il pannello è solo la sua facciata: **ciò che scrivi tu nei file del server, il pannello lo vede, lo mostra e lo
lascia com'è.** Ci scrive sopra il suo solo quando glielo chiedi tu.

Il pannello si occupa delle impostazioni nella tabella qui sotto. A ogni avvio le legge una per una, e ne scrive una solo quando nessuno
l'ha toccata da quando il pannello l'ha lasciata: un'impostazione che manca ancora, o una che una versione nuova del pannello scrive in
un altro modo. I file nominati qui stanno sotto `/usr/local/etc`.

| Servizio | Di che cosa si occupa |
|---|---|
| Postfix, `main.cf` | `disable_vrfy_command = yes` (nessuno può chiedere quali caselle esistono); `smtpd_sasl_auth_enable = no`, quando `master.cf` lo accende per le porte 465 e 587: sulla porta 25 non entra nessuno; `smtp_tls_security_level` da `may` a `dane`, dove il resolver del server controlla DNSSEC; il controllo dei limiti di invio e delle quote; le tabelle degli indirizzi e di chi può spedire con quale indirizzo, con le restrizioni su chi spedisce (sulle porte 465 e 587 anche in `master.cf`). Dopo che hai scelto IPv4 o IPv6 nel pannello: `inet_protocols` e `smtp_address_preference` |
| Postfix, due dei suoi file `mysql-…` | il testo di `mysql-sender-login-maps.cf` e `mysql-virtual-mailbox-addresses.cf`: chi può spedire con quale indirizzo, e indirizzi raccogli-tutto che non si prendono la posta di una casella |
| Dovecot, `conf.d/` | per intero `10-sockets.conf`, `10-managesieve-local.conf`, `15-special-folders.conf`, `16-learn-from-users.conf` e `90-quota.conf`; in `10-auth-worker.conf`, solo che non sia root. In `dovecot.conf`: POP3, `listen` dopo che hai scelto IPv4 o IPv6, e che il gruppo `mail` non sia dato dove non serve a nulla |
| I filtri della posta | lo script di ogni casella, da ciò che è salvato nella sua pagina; e `dovecot/sieve/spam-to-junk.sieve` |
| Rspamd, Redis, ClamAV | `lua.local.d/daemoxcp-header-from.lua` (nessuno scrive nella riga `From:` un indirizzo che non è suo); `local.d/dkim_signing.conf`, con quale chiave firma ogni dominio; `local.d/antivirus.conf`, solo dalla pagina dell'antivirus; la password del controller di Rspamd; Redis su un socket che apre solo Rspamd; il gruppo del socket di ClamAV |
| nginx | `daemoxcp-mail-realip.conf`; la porta del pannello nelle righe che portano a lui; in `nginx.conf` nessuna versione mostrata, nessuna risposta ai nomi sconosciuti, le intestazioni di sicurezza per il browser, 403 ai visitatori bloccati; nel sito pubblico della porta 443, 429 a chi supera i suoi limiti, e il file di MTA-STS |
| PHP | il pool della webmail, `php-fpm.d/roundcube.conf`, tranne le righe `pm…`, che sono sempre tue; che il processo principale di PHP non sia root; un `php.ini`, quando non c'è. Con un tuo pool accanto, il pannello lascia stare tutto PHP-FPM |
| Roundcube | in `config.inc.php`: il plugin del pannello nell'elenco, il suo blocco per il cambio della password, `cipher_method`, il nome e la prima lingua della webmail |
| fail2ban | i suoi file con «DaemoxCP Mail» nella prima riga, in `filter.d/`, `action.d/` e `jail.d/`; la jail del pannello in `jail.local`; che le cinque jail della posta siano in `jail.d/mail.local`, e la porta della webmail nella sua jail |
| MySQL | in `my.cnf`, `bind-address = 127.0.0.1` e `mysqlx = OFF` |
| Il firewall | le regole della pagina *Firewall*, `/etc/pf.anchors/panel-fw.conf`. Per `/etc/pf.conf`: [le tue regole](#le-tue-regole-del-firewall) |
| Il sistema | `mail/mailer.conf`: i messaggi del server passano da Postfix; `syslogd_flags` e `rspamd_user` in `/etc/rc.conf`; i file `daemoxcp-mail-…` in `newsyslog.conf.d/` |

**Quando ne hai cambiata una, o l'hai tolta**, la pagina *Diagnostica*, *Modificato a mano*, ha le tue righe accanto a quelle del
pannello, e a che cosa servono. La Home dice quante sono, in una riga. I pulsanti sono due:

- **Usa quella del pannello** scrive le righe del pannello. Prima i tuoi file vengono copiati in `/var/db/daemoxcp-mail/by-hand/`, e se
  con le righe del pannello il servizio non funziona tornano com'erano;
- **Lascia la mia** la toglie dalla Home, finché non cambia di nuovo. Non premere nessuno dei due per il server è lo stesso: non viene
  scritto nulla.

**Un collegamento resta un collegamento.** Se `main.cf` o un altro di questi file è un link a un file che tieni altrove, per esempio
la tua configurazione in git, il pannello legge il tuo, e *Modificato a mano* dice dove porta il link. Ai suoi avvii non ci scrive nulla. Una modifica
che chiedi in una pagina entra nel tuo file, e il link resta; *Usa quella del pannello* mette un file del pannello al posto del link, e lascia il tuo
com'è. Quando il link è la cartella, quel pulsante scrive nel tuo file, dopo averne fatto una copia. Le cartelle per arrivare al tuo file devono essere di root, e nessun altro deve poterci scrivere: altrimenti il pannello non
cambia nulla e dice quale cartella è.

Una scelta che ha il suo posto in una pagina segue il file: accendi POP3 in `dovecot.conf`, e le *Impostazioni* lo mostrano acceso. Ciò che
fai in una pagina entra nel tuo file senza toccare il resto: una nuova chiave DKIM cambia solo le righe del suo dominio, un altro nome per
la webmail solo `server_name` e il certificato. Quando il pannello non capisce dove scrivere, non scrive nulla e lo dice.

**Come fa a saperlo.** In `/var/db/daemoxcp-mail/by-hand.json` annota un'impronta di ciò che ha lasciato in ogni posto, non il testo. Se le
note non si possono leggere, non scrive sopra a nulla. Dal terminale: `grep HandEdits /var/db/daemoxcp-mail/panel.log`.

**Che cosa questo non copre.** Le versioni fino alla 1.0.9 riscrivevano queste impostazioni a ogni avvio. Dopo la 1.0.9, il primo avvio
del pannello considera tuo tutto ciò che è diverso da come lo scriveva quella versione, commenti compresi; solo un file che avevi tolto
del tutto torna, una volta. Dopo una più vecchia, che ne scriveva alcune in un
altro modo, scrive le sue, con una copia di ciò che c'era in `/var/db/daemoxcp-mail/by-hand/`. Se torni a una di quelle versioni,
scriverà di nuovo sopra alle tue modifiche a ogni avvio. Se poi aggiorni di nuovo, il pannello guarda tutto come dopo il primo aggiornamento. Il pulsante
che installa le jail della posta scrive la porta, il registro, l'azione e se ogni jail è accesa; i numeri che hai dato loro e ciò che hai
aggiunto restano. L'installazione e la reinstallazione (menu 3, e 7) scrivono tutti questi file da capo, dopo aver chiesto, con una copia
di quelli di prima in `/var/db/daemoxcp-mail/config-before-install-<data>.tar.gz`; un tuo file a cui portava un collegamento resta com'è.

**Rimesso ancora a posto a ogni avvio**, perché senza il pannello o la posta non funzionano:

| Che cosa | Perché |
|---|---|
| I programmi del pannello: il suo servizio, il programma dei suoi aggiornamenti, i suoi due plugin in Roundcube | sono parte di lui, non configurazione |
| L'utente e la password con cui Postfix, Dovecot e Roundcube leggono MySQL, e che cosa può leggere lì ognuno di loro; una password per il root di MySQL, se non ne ha | li fa il pannello, e devono essere uguali dalle due parti |
| Proprietari e permessi | solo `vmail` apre la posta in `/var/vmail`; `/var/mail` ha lo sticky bit e `/var/mail/sieve` è di root; la configurazione e le cartelle di Roundcube sono sue; nginx può leggere il file pubblico di MTA-STS |
| I pacchetti, solo dopo un aggiornamento interrotto a metà, per esempio dalla corrente | il pannello finisce ciò che era rimasto a metà. I pacchetti della posta si ribloccano, quelli mancanti o rovinati si installano di nuovo, i servizi che erano in funzione ripartono. Se il Java del pannello non parte più, il suo servizio rimette prima la copia del Java di prima |

Ciò che le versioni di prima del pannello scrivevano in una forma che non si usa più (i commenti, la consegna da Postfix a Dovecot, la
cartella di ogni casella e dei filtri) viene portato una volta alla forma di oggi, solo dove è ancora come l'avevano scritto loro. Nel
file degli alias si aggiungono solo i nomi che mancano.

**Mai toccato a un avvio:** tutto il resto. Le altre righe di Postfix, gli altri file di Dovecot, i punteggi e le azioni di Rspamd, i
numeri in `my.cnf` e `php.ini`, i tempi e i tentativi di ogni jail. Per la rotazione di un registro puoi anche scrivere un file di
newsyslog tuo: il pannello allora toglie il suo.

### Se il filtro antispam si ferma

Rspamd controlla ogni messaggio, contro spam e virus, e firma quelli che partono. Mentre non risponde, per un guasto, un
aggiornamento o un riavvio, Postfix fa una di due cose. Scegli tu in *Impostazioni*, *Se il filtro antispam si ferma*:

| | La posta aspetta (consigliato) | La posta passa senza controllo |
|---|---|---|
| Un messaggio da un altro server | si sente dire di tornare più tardi: l'altro server riprova da solo, di solito per qualche giorno | entra, spam e virus compresi |
| Un messaggio da un programma di posta o dalla webmail | viene rifiutato subito, dicendo di riprovare più tardi | parte senza firma DKIM, e nessuno controlla l'indirizzo in `From:` |
| Ciò che scrive il server stesso, come i codici di accesso | parte, senza firma | parte, senza firma |
| In `/usr/local/etc/postfix/main.cf` | `milter_default_action = tempfail` | `milter_default_action = accept` |

Un'installazione nuova aspetta. Un server aggiornato da una versione in cui la scelta non c'era tiene quello che ha, `accept`,
finché non scegli tu. Il pannello non scrive mai questo valore da solo: la pagina mostra quello che c'è nel file, anche un valore
tuo, e lo cambia solo quando premi il pulsante. Senza il pannello, come root:

```sh
postconf milter_default_action              # com'è adesso
postconf -e milter_default_action=accept    # per cambiarlo
postfix reload
```

### Le tue regole del firewall

`/etc/pf.conf.local` è tuo: il pannello lo legge alla fine del suo `pf.conf` e non lo scrive mai. Per esempio, per far entrare
un tuo servizio e tenere fuori una rete (`198.51.100.0/24` è un esempio):

```
pass in proto tcp to port 8089 keep state
block in quick proto tcp from 198.51.100.0/24
```

Il file deve essere di root, e solo root deve poterlo scrivere. Dopo un cambiamento: `service daemoxcp_mail restart` (la posta non
si ferma). pf prende le regole tutte o nessuna, e FreeBSD lo fa partire senza regole quando trova un errore. Per questo il
pannello chiede prima a pf, e `pf.conf` legge una copia del tuo file come pf l'ha accettato,
`/var/db/daemoxcp-mail/pf.conf.local.accepted`. Un file con un errore, o che possono scrivere anche altri, non viene preso:
restano le regole che pf aveva accettato prima, e il registro e il controllo dell'installazione dicono perché. Uno sbaglio fatto
dopo non può lasciare il server senza firewall al prossimo avvio.

I commenti che scrivi nell'`/etc/pf.conf` del pannello restano sopra le regole di cui parlano. Se togli il file, il pannello non lo
rimette: lo riscrive la pagina *Fail2ban*, quando glielo chiedi.

Puoi anche tenere un `pf.conf` tutto tuo. Allora il pannello non lo tocca, e **queste protezioni le scrivi tu**:

- i blocchi in pf, l'anchor di fail2ban e la tabella dei blocchi a mano: la pagina *Fail2ban* ci mette le loro righe, sopra le tue regole, solo se glielo chiedi;
- la porta del pannello solo dagli indirizzi di Cloudflare;
- il servizio dei metadati del fornitore (`169.254.169.254` e `fd00:ec2::254`) solo per root;
- le regole della pagina *Firewall*: paesi, indirizzi ammessi e bloccati;
- ciò che non è fatto entrare, scartato.

Le tue regole possono stare anche in un altro file, quello che `pf_rules` nomina in `rc.conf`. È tuo allo stesso modo: il pannello non
scrive un `/etc/pf.conf` accanto e non accende `pf`, e la pagina *Fail2ban* dice che cosa serve ai blocchi; quelle righe ce le metti tu.

`java -jar daemoxcp-mail.jar --pf-rules`, da `/home/panel`, stampa le regole che il pannello scriverebbe, e non cambia niente. Se
il firewall del server è `ipfw`, il pannello lo lascia stare e non accende `pf` accanto: allora i blocchi di fail2ban hanno bisogno
di una tua regola in `ipfw`.

### A che cosa si collega

Il pannello non manda al suo autore niente di te o del tuo server: non ci sono statistiche né controlli di licenza. Queste
sono le connessioni che apre da solo, e a che cosa serve ognuna:

| Dove | Quando | A che cosa serve |
|---|---|---|
| `api.github.com` | una volta al giorno | se c'è una versione nuova. Si può spegnere dalla pagina *Aggiornamenti* |
| `github.com` | quando installi un aggiornamento del pannello | i file della release, controllati con la firma |
| `www.freebsd.org` | una volta al giorno | fino a quando la tua release di FreeBSD riceve correzioni |
| il DNS che hai scelto: da solo, il server chiede a chi pubblica ogni nome; con Cloudflare, Google, Quad9 o indirizzi tuoi chiede a loro, e gli elenchi contro lo spam vengono comunque chiesti ai loro server | ogni volta che serve un nome | i nomi che il tuo server cerca. Con Cloudflare, Google e Quad9 le domande viaggiano cifrate (porta 853); se la tua rete non fa uscire da quella porta, il pannello lo dice, e viaggiano in chiaro |
| `update.freebsd.org`, `pkg.freebsd.org` e i suoi mirror | quando apri *Aggiornamenti* o premi *Cerca aggiornamenti*; prima del rapporto via email; a ogni installazione o aggiornamento | le patch e i pacchetti di FreeBSD, firmati da FreeBSD |
| `vuxml.freebsd.org` | ogni notte, con il controllo dei pacchetti di FreeBSD; all'avvio del pannello, se il server non ce l'ha ancora; quando premi *Cerca aggiornamenti* o guardi che cosa cambia un aggiornamento; prima del rapporto via email | l'elenco delle vulnerabilità conosciute. Si scarica intero: quali pacchetti hai resta sul server |
| `www.cloudflare.com` | una volta al giorno | gli indirizzi di Cloudflare |
| `api.cloudflare.com` | solo con un tuo token di Cloudflare nel pannello | i record DNS |
| `acme-v02.api.letsencrypt.org` | solo con i certificati di Let's Encrypt | per chiederli e rinnovarli |
| `api.ipify.org`, `icanhazip.com`, `ifconfig.me` | quando una pagina (*DNS*, *Impostazioni*, quella della webmail, gli elenchi di blocco) ha bisogno dell'indirizzo pubblico del server e le sue schede di rete non ne hanno uno | l'indirizzo che vedono gli altri server |
| `169.254.169.254` | quando guardi gli indirizzi del server | il servizio di Hetzner, dentro la sua rete, per l'indirizzo e il gateway IPv6 |
| `www.ipdeny.com` | solo con una regola per un paese nella pagina *Firewall* | le reti di quel paese |
| `ipapi.co`, e i server `whois` | solo quando chiedi di chi è un indirizzo, nella pagina *Fail2ban* | il paese e il proprietario. Il servizio vede l'indirizzo che chiedi |
| `www.rfc-editor.org` | quando si controllano gli standard che il pannello segue, nella *Diagnostica* e nel rapporto | se uno è stato sostituito |
| i server di posta di Google, Apple e Microsoft, porta 25 | quando la *Diagnostica* controlla se la posta può uscire dal server | molti fornitori chiudono la porta 25. Legge il saluto e chiude: nessun messaggio, nessun indirizzo |
| gli elenchi pubblici di blocco, via DNS | quando guardi se il tuo indirizzo è in uno di loro | la posta che parte da un indirizzo in elenco viene rifiutata |
| `1.1.1.1` e `8.8.8.8`, via DNS | dopo aver scritto un record DKIM | se si vede da fuori |
| `autoconfig.<dominio>`, `mta-sts.<dominio>` dei tuoi domini | quando la loro pagina li guarda, e dopo averli preparati | se rispondono come li troverebbe un programma di posta o un altro server |
| i server dell'ora di `ntpd`, quello di FreeBSD | sempre, quando l'orologio è tenuto giusto | l'ora |
| i server dei nomi di un dominio | dopo aver scritto un record DNS per un certificato | se c'è già |
| `pkg.freebsd.org`, `www.cloudflare.com` | quando cambi gli indirizzi del server | se con quelli nuovi il server raggiunge ancora la rete |
| il nome del pannello, della posta e della webmail | quando guardi il controllo dell'installazione | che cosa vede un estraneo da fuori |

I programmi della posta hanno connessioni loro: **Postfix** consegna la posta e interroga il DNS; **Rspamd** chiede agli elenchi
pubblici e al servizio dei suoi autori se un messaggio è spam conosciuto (manda delle impronte del messaggio, non il messaggio);
**ClamAV** scarica le firme dei virus. Sono le impostazioni dei pacchetti, e si cambiano nei loro file.

### Togliere il pannello e tenere la posta

La posta non passa dal pannello: Postfix, Dovecot, Rspamd e la webmail vanno avanti senza, anche dopo un riavvio. **Si ferma**
quello che il pannello faceva per loro:

- **nessuno rinnova più i certificati di Let's Encrypt**: prima che scadano, rinnovali in un altro modo;
- nessuno aggiorna più i pacchetti uno per volta, con una via di ritorno: da adesso `pkg upgrade` aggiorna anche quelli della
  posta, e dopo guardi tu se è ripartito tutto;
- i limiti su quanto spedisce ogni casella, il filtro antispam che impara da ciò che le persone spostano in *Junk*, la pagina dei
  filtri, lo svuotamento automatico di *Junk*, il cambio della password dalla webmail e *Apri la webmail*;
- la configurazione automatica dei programmi di posta, i rapporti via email;
- le regole della pagina *Firewall* (paesi, indirizzi ammessi e bloccati), dal prossimo riavvio del server.

Da root:

```bash
service daemoxcp_mail stop
sysrc -x daemoxcp_mail_enable
rm -f /usr/local/etc/rc.d/daemoxcp_mail /usr/local/sbin/daemoxcp-mail-update
postconf -e "smtpd_data_restrictions = $(postconf -h smtpd_data_restrictions | sed 's/check_policy_service { unix:private.daemoxcp-sending-limits[^}]*}[, ]*//')"
rm -f /usr/local/etc/dovecot/conf.d/16-learn-from-users.conf   # nessuno svuoterebbe la cartella che riempie
rm -f /var/db/daemoxcp-mail/dovecot_master.key                 # con questa il pannello apriva una casella
: > /usr/local/etc/dovecot/master-users
service postfix reload && service dovecot reload
rm -rf /var/spool/daemoxcp-learn
sed -i '' -e '/^\/\/ BEGIN daemoxcp-mail/,/^\/\/ END daemoxcp-mail/d' -e "s/'daemoxcp_mail_sso', *//" /usr/local/www/roundcube/config/config.inc.php
rm -rf /usr/local/www/roundcube/plugins/daemoxcp_mail_sso /usr/local/www/roundcube/plugins/daemoxcp_mail_cleanup
sed -i '' '/^\[daemoxcp-mail-auth\]/,/^$/d' /usr/local/etc/fail2ban/jail.local
fail2ban-client reload
rm -f /usr/local/etc/fail2ban/filter.d/daemoxcp-mail-auth.conf /usr/local/etc/newsyslog.conf.d/daemoxcp-mail-auth.conf /var/log/daemoxcp-mail-auth.log*
cd /home/panel && rm -rf daemoxcp-mail.jar database install_scripts admin run.sh
ls -d /home/panel-upgrade-* 2>/dev/null | xargs rm -r
pw userdel daemoxcp_mail
pw userdel sievec
rm -f /var/mail/daemoxcp_mail /var/mail/sievec
chown -R root:wheel /usr/local/etc/daemoxcp-mail && chmod -R go-rwx /usr/local/etc/daemoxcp-mail
grep -v '^#' /var/db/daemoxcp-mail/locked-packages.txt | xargs pkg unlock -y
```

- `/usr/local/etc/daemoxcp-mail/` resta, solo per root: contiene le password di MySQL (`root-secrets.properties`).
- `/var/db/daemoxcp-mail/` e `/usr/local/libexec/daemoxcp-mail/` restano: lì `pf`, fail2ban, nginx, PHP e la webmail leggono i
  loro elenchi. Restano anche i database di MySQL: ci sono i domini, le caselle e gli alias.
- `/etc/pf.conf` resta e continua a proteggere il server: da adesso è tuo. Le tue regole stanno nella copia che legge, non in
  `/etc/pf.conf.local`. La porta del pannello (`2096`) si può togliere dalle ultime righe; poi `service pf reload`.
- I blocchi a mano restano, anche quelli con una scadenza: non li fa finire più niente. Togli la riga da
  `/var/db/daemoxcp-mail/permaban.list`, poi `pfctl -t permaban -T replace -f /var/db/daemoxcp-mail/permaban.list`.
- Gli indirizzi di Cloudflare non si aggiornano più. Cambiano di rado, ma se la webmail sta dietro Cloudflare confronta ogni tanto
  `/usr/local/etc/nginx/daemoxcp-mail-realip.conf` con <https://www.cloudflare.com/ips/>.
- Se avevi acceso MTA-STS, cancella dal DNS il record `_mta-sts` di ogni dominio: nessuno rinnova il certificato del nome che
  pubblica la regola, e quando scade la regola non risponde più.
- Le cartelle `/home/panel-upgrade-…` contengono i dati del pannello com'erano prima di ogni aggiornamento, segreti compresi: per
  questo si tolgono. I boot environment (`before-panel-upgrade-…`, `reinstall-before-…`) restano: li mostra `bectl list`, e
  `bectl destroy` ne toglie uno.
- Restano gli utenti `vmail` (la posta è sua), `roundcube` e, con Let's Encrypt, `acme`; restano i servizi con i loro pacchetti, e i
  registri delle installazioni, in `/var/log/daemoxcp-mail/`.

Per togliere tutto, posta compresa, salva ciò che ti serve e riparti da un server nuovo: è più veloce e più sicuro che disfare
una cosa per volta.

---

## Installazione

Tutta l'installazione, da un server FreeBSD appena creato a un server di posta il cui pannello torna da solo dopo
un riavvio. Fai i passi in quest'ordine: ognuno si appoggia ai precedenti. Gli esempi usano `example.com`,
`203.0.113.10` e `2001:db8::10`: al loro posto metti i tuoi nomi e i tuoi indirizzi.

Sul server ci vuole circa mezz'ora; l'installazione del server di posta vero e proprio, al passo 6, dura pochi
minuti. L'apertura della porta 25 in uscita (passo 1) dipende dal fornitore e può volerci di più: comincia da lì.

### Cosa serve prima di cominciare

- **Un server** con FreeBSD 15.1 o successivo (amd64 o arm64, provato solo su arm64) su **ZFS**, un indirizzo IPv4
  pubblico, uno IPv6 pubblico o tutti e due, **4 GB di RAM** e almeno 20 GB di disco.
- **Accesso root via SSH con una chiave.**
- **I tuoi domini, col DNS su Cloudflare** (basta il piano gratuito): è la strada che consigliamo, e quella che segue
  questa guida. Se tieni il DNS altrove, leggi prima [Senza Cloudflare](#senza-cloudflare).
- **Tre nomi**, ognuno con un ruolo preciso:

  | Nome (esempio) | Che cos'è | In Cloudflare |
  |---|---|---|
  | `mail.example.com` | il server di posta: MX, SMTP, IMAP, il DNS inverso del server | **Solo DNS** (nuvola grigia) |
  | `webmail.example.com` | la webmail (Roundcube), sulla porta **8443** | **Proxy** (nuvola arancione) |
  | `mail1.example.net` | questo pannello, sulla porta **2096**, in un dominio tenuto solo per i pannelli | **Proxy** (nuvola arancione) |

  Webmail e pannello hanno due nomi perché ognuno ha il suo certificato e la sua porta.
  Il nome della posta deve essere diverso da tutti e due: la posta (25, 465, 587, 993) non passa dal proxy di Cloudflare,
  i due nomi web sì. Cloudflare fa da proxy HTTPS sulle porte 443, 2053, 2083, 2087, **2096** e **8443**: per
  questo pannello e webmail usano quelle due. Il menu ti lascia scriverne altre (*Tutto in una pagina*): dietro Cloudflare
  il pannello può avere 2053, 2083, 2087 o 8443 se non c'è già la webmail, e la webmail quelle o la 443. La stessa porta va
  poi nel firewall del tuo fornitore.

I tre nomi stanno in due domini, tutti e due su Cloudflare:

| Dominio (esempio) | A che cosa serve | Chi può aprirlo |
|---|---|---|
| `example.net` | **solo i pannelli**: `mail1.example.net` per questo server, e `web1.example.net` se usi anche [DaemoxCP Web](https://github.com/DaemoxCP/DaemoxCP-web) su un altro | **solo i tuoi indirizzi** |
| `example.com`, e gli altri tuoi domini di posta | la posta: `mail.example.com`, `webmail.example.com`, le caselle | tutti |

**Perché un dominio solo per i pannelli.** Così una sola regola di Cloudflare chiude tutto il dominio a chiunque non sia
tu, senza eccezioni da azzeccare: un sito o una webmail aggiunti dopo non possono restare chiusi per sbaglio, e un
pannello non può restare aperto per sbaglio. A quel dominio non serve altro: né siti, né posta. Ne basta uno per tutti i
tuoi server.

```
tu, da un indirizzo del tuo elenco       ──► Cloudflare ──► firewall del fornitore ──► il pannello (2096)
chiunque altro, col nome del pannello    ──► Cloudflare: bloccato, non vede nemmeno la pagina di accesso
chiunque, con l'indirizzo del server     ──► firewall del fornitore: nessuna risposta
```

Ogni server ha il suo nome nel dominio dei pannelli. Se non hai un dominio da tenere per i pannelli, usa almeno un nome
che usa solo il pannello, per esempio `panel.example.com`: il passo 2 dice come cambia la regola.

### Passo 1 — Dal fornitore (esempio: Hetzner Cloud)

1. **DNS inverso.** Imposta il DNS inverso (PTR) dell'indirizzo IPv4 del server, e di quello IPv6 se lo usi, al
   nome della posta (`mail.example.com`). Su Hetzner Cloud: il server, *Networking*, il pulsante di modifica
   accanto all'indirizzo. I grandi fornitori di posta rifiutano, o mettono nello spam, la posta da un indirizzo
   il cui DNS inverso non corrisponde.
2. **Porte 25 e 465 in uscita.** Molti fornitori le tengono chiuse. Hetzner Cloud le chiude tutte e
   due e le apre su richiesta dopo un mese da cliente, con la prima fattura pagata: nella richiesta scrivi che il
   server è un server di posta. La posta in arrivo funziona anche senza; quella in uscita resta in coda. Il
   pannello lo controlla per te: *Diagnostica*, *Controlla tutto*, «Posta in uscita (porta 25)».
3. **Il firewall del fornitore**, se ne ha uno. Hetzner Cloud ce l'ha (*Firewalls*), altri fornitori no. Ferma le
   richieste prima che arrivino al server. Crea un firewall con queste regole **in ingresso** e collegalo al server.
   L'uscita lasciala com'è.

   | Regola | Protocollo | Porte | Origini |
   |---|---|---|---|
   | SSH | TCP | 22 (o la porta del tuo sshd) | **solo il tuo indirizzo IP**: il tuo IPv4 come `/32` e, se ce l'hai, il tuo IPv6 come `/128` |
   | Posta | TCP | 25, 80, 143, 443, 465, 587, 993 | qualsiasi IPv4, qualsiasi IPv6 |
   | POP3, solo se lo accendi poi in *Impostazioni* | TCP | 110, 995 | qualsiasi IPv4, qualsiasi IPv6 |
   | Pannello e webmail | TCP | 2096, 8443 | **solo gli indirizzi di Cloudflare** |

   Gli indirizzi di Cloudflare sono pubblicati su <https://www.cloudflare.com/ips-v4> e
   <https://www.cloudflare.com/ips-v6>. Col pannello acceso, la sua pagina *Firewall* ha la scheda «Il firewall
   del tuo provider» con l'elenco pronto da incollare e le stesse regole calcolate dalle porte vere del server.

   Non serve nessun'altra regola in ingresso: in particolare **nessuna per la 53 (DNS) e nessuna per la 123
   (NTP)**. Il firewall di Hetzner Cloud tiene lo stato, quindi le risposte alle richieste del server rientrano da
   sole, e una 123 aperta esporrebbe soltanto il servizio dell'orologio.

   **L'elenco di Cloudflare cambia ogni tanto, e nel firewall del fornitore lo aggiorni tu** (sul server il pannello
   tiene aggiornato da solo quello del pf: vedi [Rete](#rete)). I token di Hetzner Cloud sono «Read» o
   «Read & Write» su tutto il progetto: un token che può cambiare il firewall può anche cancellare il server, e su
   un server di posta non ci deve stare. Quando hai messo l'elenco nel firewall premi «Ho messo questa lista nel
   firewall del mio provider»: quando Cloudflare cambia il suo elenco, la scheda e la *Diagnostica* te lo dicono.

   Altri fornitori: le stesse regole nel loro firewall. I server dedicati di Hetzner (Robot) hanno un firewall che
   **non** tiene lo stato: lì serve anche la regola che fa rientrare le risposte alle connessioni del server (TCP,
   porte 32768–65535, col flag ACK).

   **Il fornitore non ha un firewall?** Vai avanti: ci pensa pf, il firewall di FreeBSD, sul server, dove le richieste
   arrivano e vengono scartate; le regole le tiene in ordine il pannello. Col nome del pannello dietro Cloudflare, la
   2096 si apre lo stesso solo agli indirizzi di Cloudflare. Senza Cloudflare resta aperta a tutti: chiunque può vedere
   la pagina di accesso, e nessuno entra senza la tua passkey o un codice. La webmail, 8443, è aperta a tutti, per chi
   ha una casella. Anche la porta 22 la vedono tutti: fai entrare in SSH solo con la chiave, senza password. Quando il
   pannello gira, diglielo: *Firewall* › *Il firewall del tuo provider* › *Il mio fornitore non ha un firewall*.

### Passo 2 — Su Cloudflare

1. **Record DNS**:

   | Dominio | Tipo | Nome | Contenuto | Stato del proxy |
   |---|---|---|---|---|
   | `example.com` | A | `mail` | `203.0.113.10` (l'IPv4 del server) | **Solo DNS** |
   | `example.com` | AAAA | `mail` | `2001:db8::10`, se il server ha IPv6 | **Solo DNS** |
   | `example.com` | MX | `@` | `mail.example.com`, priorità 10 | — |
   | `example.com` | A | `webmail` | `203.0.113.10` | **Proxy** |
   | `example.net` | A | `mail1` | `203.0.113.10` | **Proxy** |

   Con solo IPv6, `mail`, `webmail` e `mail1` sono record AAAA con l'IPv6 del server, e non c'è nessun record A.

   Ripeti il record MX in ogni dominio di cui questo server riceve la posta. SPF, DKIM, DMARC, MTA-STS, autoconfig
   e i record SRV li scrive dopo il pannello stesso (passo 7): non li scrivi tu.
2. **Modalità di cifratura SSL/TLS: Full (strict)**, in tutti e due i domini. Cloudflare parla al server in HTTPS e ne
   controlla il certificato.
3. **Due certificati d'origine**, uno per ciascuno dei due nomi, ognuno fatto nel suo dominio.
   *SSL/TLS*, *Origin Server*, *Create Certificate*: tipo di chiave RSA (2048), validità fino a 15 anni. Cloudflare
   mostra la chiave privata solo qui, mai più: salva subito certificato e chiave, ognuno nel suo file.

   | Nel dominio | Nome | Salvalo come |
   |---|---|---|
   | `example.net` | `mail1.example.net` | `panel-origin.pem` e `panel-origin.key` |
   | `example.com` | `webmail.example.com` | `webmail-origin.pem` e `webmail-origin.key` |

   Con pannello e webmail nello stesso dominio basta un certificato con tutti e due i nomi: salvane una seconda copia
   con i nomi dei file della webmail, perché il passo 6 chiede tutte e due le coppie.
4. **Un token API per il pannello.** *My Profile*, *API Tokens*, *Create Token*, modello *Edit zone DNS*. Ha già
   **Zone › DNS › Edit**: aggiungi **Zone › Zone › Read**, e in *Zone Resources* › *Include* › *Specific zone*
   scegli ogni dominio di posta. Mai la Global API Key. Lo inserisci nel pannello al passo 7.
5. **Al pannello arrivano solo i tuoi indirizzi (consigliato).** Nessuno entra senza una passkey o un codice, ma
   nessun altro ha bisogno di vedere nemmeno la sua pagina di accesso. Una regola personalizzata di Cloudflare blocca
   ogni richiesta al pannello che non viene dai tuoi indirizzi, prima che arrivi al server. Il piano Free lo permette:
   5 regole personalizzate e un elenco.

   Quando il pannello gira, *Impostazioni* › *Chi può aprire questo pannello* scrive questa regola per te: conosce
   l'indirizzo da cui sei, aggiungi gli altri, copi la regola e la incolli su Cloudflare. «Controlla da fuori», nello
   stesso riquadro, dice che cosa trovano tutti gli altri. A mano, o prima di installare il pannello:

   1. **L'elenco dei tuoi indirizzi.** Nell'account, *Configurations* › *Lists* › *Create new list* (ci porta anche
      il link *Manage lists* accanto al valore di una regola; i nomi cambiano con la lingua della dashboard):
      tipo di contenuto **IP**, un nome come `panel_admins` (solo lettere minuscole, cifre e `_`), e i tuoi
      indirizzi: il tuo IPv4 e, se ce l'hai, la tua rete IPv6 come `/64`, perché l'indirizzo IPv6 di casa di solito
      cambia dentro il suo `/64`.

      Il piano Free dà un elenco solo per tutto l'account. Se Cloudflare dice che hai raggiunto il limite dei tuoi
      elenchi e quello che hai non è un elenco di indirizzi tuoi, l'elenco non serve: scrivi gli indirizzi dentro la
      regola, separati da uno spazio (la regola del punto 2, con *Edit expression*):

      ```
      (not ip.src in {198.51.100.7 2001:db8:1:2::/64})
      ```

   2. **La regola.** Nella zona del pannello, *Security rules* › *Create rule* › *Custom rules*:
      campo **IP Source Address**, operatore **is not in list**, valore `panel_admins`, azione **Block**.
      L'espressione che ne viene fuori:

      ```
      (not ip.src in $panel_admins)
      ```

      Questa blocca tutta la zona, ed è giusto per un dominio tenuto per i pannelli. In un dominio che serve anche
      la webmail, i nomi della posta o dei siti, limitala al nome del pannello (*Edit expression*):

      ```
      (http.host in {"panel.example.com" "panel.example.com:2096"} and not ip.src in $panel_admins)
      ```

      Non metterci il nome della webmail, a meno che la webmail la usi solo tu: i proprietari delle caselle ci
      entrano da ovunque.
   3. **Controlla, quando il pannello è partito.** Dal tuo indirizzo il pannello si apre; da un altro, per esempio un
      telefono sulla rete mobile, Cloudflare mostra la sua pagina di blocco. Con l'indirizzo del server non risponde a
      nessuno, nemmeno a te:

      ```bash
      curl -sk -m 8 -o /dev/null https://203.0.113.10:2096/ && echo "APERTO: guarda il firewall del fornitore" || echo "chiuso, come deve essere"
      ```

   Se qualcosa non va:

   | Che cosa vedi | Perché, e che cosa fare |
   |---|---|
   | La pagina di blocco di Cloudflare, dal tuo indirizzo | La pagina mostra l'indirizzo da cui arrivi: non è nell'elenco. Spesso è quello IPv6, perché il browser usa IPv6 quando può: aggiungi il suo `/64` |
   | Funzionava, e adesso sei bloccato | Il tuo indirizzo è cambiato: aggiungi quello nuovo all'elenco dalla dashboard di Cloudflare, che raggiungi da ovunque |
   | Il pannello si apre anche dal telefono | La regola è in un altro dominio, o non è attiva, oppure il record del pannello è **Solo DNS**: mettilo **Proxy** |
   | Errore 521 o 522 | Cloudflare non raggiunge il server: il pannello è fermo, oppure il firewall del fornitore non fa entrare gli indirizzi di Cloudflare sulla 2096 |
   | Errore 525 o 526 | Il certificato che hai dato al pannello (passo 6, opzione 2) non è per il nome del pannello, o è scaduto: fanne uno d'origine per `mail1.example.net` |
   | «Misdirected request: this server does not answer to this name» | Il pannello risponde solo al suo nome. Dagli il nome che hai aperto nell'opzione 2 del menu, oppure correggi il record DNS: porta a un altro server |
   | Il pannello risponde con l'indirizzo del server | La porta 2096 è aperta a tutti. Il firewall del fornitore deve far entrare solo gli indirizzi di Cloudflare; sul server, accendi *Solo da Cloudflare* in *Diagnostica* › *Chi il pannello riconosce come Cloudflare* |
   | Non sai quale di queste cose sia | *Impostazioni* › *Chi può aprire questo pannello* › *Controlla da fuori* lo dice, e che cosa fare |

   La regola tiene solo perché la 2096 accetta solo gli indirizzi di Cloudflare, nel firewall del fornitore del passo 1
   e, ci pensa il pannello, nel pf del server: altrimenti chi conosce l'indirizzo del server potrebbe arrivare alla 2096
   direttamente, saltando Cloudflare e l'elenco.

### Senza Cloudflare

Il server di posta, la webmail e il pannello funzionano anche senza. Che cosa cambia, passo per passo:

| Passo | Con Cloudflare | Senza |
|---|---|---|
| 1, il firewall del fornitore | pannello e webmail (2096, 8443) solo dagli indirizzi di Cloudflare | il pannello, 2096, **solo dai tuoi indirizzi**, come SSH (se il fornitore non ha un firewall, la sua pagina di accesso la vedono tutti); la webmail, 8443, da tutti, così chi ha una casella può aprirla |
| 2, i record | la tabella qui sopra | gli stessi record, dove tieni il DNS. Non c'è nessun proxy: i tre nomi portano dritti al server |
| 2, i certificati del pannello e della webmail | i *certificati d'origine* di Cloudflare, validi fino a 15 anni | un certificato per ognuno dei due nomi, di una qualsiasi autorità di cui i browser si fidano, con la sua catena. Li incolli al passo 6, e i nuovi prima che scadano |
| 2, il token API | il pannello ci scrive i record | non serve |
| 6, i nomi | il menu dice che un nome passa da Cloudflare | per il pannello dice che il nome porta dritto al server: è giusto così, scegli *Vai avanti lo stesso* |
| 7, i domini | **Configura tutto** scrive DKIM, SPF, DMARC, autoconfig, SRV e MTA-STS | la pagina *DNS* mostra MX, SPF, DKIM, DMARC, autoconfig e SRV col valore da scrivere: copi ognuno dove tieni il DNS, e la pagina dice quando è giusto. Le chiavi DKIM non ruotano da sole: quando cambi la chiave scrivi tu il record nuovo. MTA-STS, che è facoltativo, il pannello lo prepara solo su Cloudflare |
| 7, il certificato del nome della posta | Let's Encrypt attraverso il DNS di Cloudflare, rinnovato da solo | Let's Encrypt attraverso la porta 80 (*Certificati SSL*), rinnovato da solo: la porta 80 deve restare aperta dal fornitore |

### Passo 3 — Il sistema base

Entra come root e aggiorna sistema e catalogo dei pacchetti:

```bash
freebsd-update fetch install
```

```bash
pkg update && pkg upgrade
```

La prima volta `pkg` si offre di installarsi: rispondi sì. `freebsd-update fetch` mostra l'elenco dei file che
sta per cambiare in un visualizzatore: premi `q` per andare avanti. `freebsd-update` tiene il sistema com'era in un boot
environment (`bectl list` lo mostra) e può riavviare `sshd`: la sessione SSH in cui sei resta aperta. Se ha
installato un kernel nuovo, riavvia (`shutdown -r now`) prima di andare avanti.

Se `freebsd-update` risponde che non funziona con una «packaged base», FreeBSD è stato installato come *Packages*. Su un
server nuovo installalo di nuovo e scegli **Distribution Sets**: il pannello porta gli aggiornamenti di FreeBSD con
questo stesso comando.

### Passo 4 — Java

Il pannello è un programma Java 25:

```bash
pkg install openjdk25
```

OpenJDK su FreeBSD vuole `procfs` montato su `/proc`. Aggiungilo a `/etc/fstab`, così c'è anche dopo ogni riavvio,
e montalo adesso, se non è già montato (alcune immagini di FreeBSD lo hanno già):

```bash
grep -q '^proc' /etc/fstab || echo 'proc /proc procfs rw 0 0' >> /etc/fstab
```

```bash
mount | grep -q ' on /proc ' || mount /proc; java -version
```

`java -version` deve dire `25`.

### Passo 5 — Il pannello e i certificati sul server

1. **Prendi il programma di aggiornamento.** Sul server, da root, scarica `daemoxcp-mail-update.sh` dall'ultima
   [release](https://github.com/DaemoxCP/DaemoxCP-mail/releases):

   ```bash
   fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
   ```

   Controlla che il suo SHA-256 sia quello delle note della release:

   ```bash
   sha256 daemoxcp-mail-update.sh
   ```

   **Oppure controlla tutto tu prima di eseguire qualunque cosa**, con l'`openssl` di FreeBSD. Scarica la release intera:

   ```bash
   install -d -m 700 /root/panel-release && cd /root/panel-release && fetch https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail.jar https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-release.txt https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-release.txt.sig https://github.com/DaemoxCP/DaemoxCP-mail/releases/latest/download/daemoxcp-mail-update.sh
   ```

   Questa è la chiave pubblica del progetto (Ed25519). È la stessa in questa pagina, in [SECURITY.it.md](SECURITY.it.md), sul
   [sito](https://daemoxcp.github.io/it/) e in ogni copia del pannello: segnatela la prima volta, e confrontala la prossima.

   ```bash
   printf '%s\n' '-----BEGIN PUBLIC KEY-----' 'MCowBQYDK2VwAyEAqyVRBNQWvAPJCBsgKh47187HhHlOu/x0nLzqeFv0WDA=' '-----END PUBLIC KEY-----' > key.pem
   ```

   ```bash
   openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in daemoxcp-mail-release.txt -sigfile daemoxcp-mail-release.txt.sig
   ```

   Deve rispondere `Signature Verified Successfully`. La descrizione firmata contiene lo SHA-256 del jar, e questo comando li
   confronta; scrive `OK` quando sono uguali:

   ```bash
   [ "$(sha256 -q daemoxcp-mail.jar)" = "$(sed -n 's/^sha256=//p' daemoxcp-mail-release.txt)" ] && echo OK
   ```

   Il programma di aggiornamento è uno script di shell: leggilo, se vuoi sapere che cosa fa da root. Poi, nel punto che segue,
   aggiungi al comando `--source /root/panel-release`: prende i file che hai controllato, e rifà gli stessi controlli.
2. **Installa con lui il jar del pannello.** Scarica l'ultima release in `/home/panel` e la installa solo se la sua
   firma Ed25519 è quella del progetto (la chiave pubblica è scritta dentro il programma) e lo SHA-256 del jar è
   quello firmato. Mette anche sé stesso in `/usr/local/sbin`, come `daemoxcp-mail-update`, per gli aggiornamenti:

   ```bash
   sh daemoxcp-mail-update.sh install
   ```

   Il pannello sta in `/home/panel`, non in `/root`: la sua parte web gira col suo utente, `daemoxcp_mail`, che deve
   poter leggere il jar, e `/root` è chiusa agli altri utenti.

   Oppure costruisci tu il jar, su un qualsiasi computer con Java 25 e Maven, da questo repository:

   ```bash
   tools/build-jar.sh
   ```

   Scrive `target/daemoxcp-mail.jar` col numero di build e il commit dentro, e stampa lo SHA-256 del jar. Poi crea
   la cartella sul server (`install -d -m 755 /home/panel`) e copialo lì dal tuo computer:

   ```bash
   scp target/daemoxcp-mail.jar root@203.0.113.10:/home/panel/
   ```
3. **I certificati d'origine.** Al passo 6 li incolli nel menu, direttamente dalla pagina di Cloudflare: non c'è niente
   da copiare. Se preferisci dei file, mettili in una cartella che apre solo root; il pannello se ne fa una copia sua e
   dopo non gli servono più. Dal tuo computer:

   ```bash
   ssh root@203.0.113.10 'install -d -m 700 /root/certs'
   ```

   ```bash
   scp panel-origin.pem panel-origin.key webmail-origin.pem webmail-origin.key root@203.0.113.10:/root/certs/
   ```

### Passo 6 — Il menu del terminale

Apri il menu dalla cartella del pannello (dal tuo computer: `ssh -t root@203.0.113.10`). Basta una finestra normale di
80 × 24 caratteri.

```bash
cd /home/panel && java -jar daemoxcp-mail.jar
```

La prima volta chiede in che lingua deve parlare: quella del tuo terminale è già selezionata. Si ricorda la risposta, e
con **L** la cambi quando vuoi. È solo la lingua del terminale: nel browser ogni amministratore sceglie la sua.

<img src="docs/screenshots/it/terminal-menu.png" width="640" alt="Il menu del terminale: i quattro passi dell'installazione in ordine, ognuno con il suo stato, poi quello che serve più avanti: il codice di emergenza, il controllo, la manutenzione, la lingua">

**Il prossimo passo è già selezionato: premi Invio**, un passo dopo l'altro, finché il pannello è acceso.

| | Che cosa fa | Che cosa non tocca, e perché |
|---|---|---|
| **1** Fuso orario, orologio e DNS | Mostra il fuso orario, l'orologio e il DNS che il server ha adesso, e cambia solo quello che scegli tu. **Fuso orario**: da un elenco, l'area e poi la città. **Orologio**: tenuto giusto da `ntpd`, che fa parte di FreeBSD, perché con l'ora sbagliata i certificati e i codici di accesso vengono rifiutati. **DNS**: il server da solo, col risolutore di FreeBSD (consigliato), Cloudflare, Google, Quad9, quelli del tuo fornitore, o indirizzi tuoi. Dopo un cambio il pannello controlla che i nomi si trovino, che le loro firme (DNSSEC) vengano verificate e che le domande viaggino cifrate; se i nomi non si trovano, rimette da solo il DNS di prima; se la rete non fa uscire le domande cifrate, tiene quello che hai scelto, gli chiede in chiaro, e lo dice. Tutto si può cambiare anche dopo dal browser, nella pagina *Diagnostica* | Quello che non cambi. Se qui non scegli un DNS, il passo 3 dà al server un risolutore tutto suo, perché gli elenchi contro lo spam non rispondono a quelli condivisi; quello che scegli resta |
| **2** Nomi di pannello e webmail, certificati, amministratore | Chiede una cosa alla volta e controlla ogni risposta prima della successiva: il nome del pannello (`mail1.example.net`) col suo certificato, quello della webmail (`webmail.example.com`) col suo, il tuo nome utente e la tua email. *Tutto in una pagina* ha anche le porte | Il DNS e Cloudflare: ti dice quale record creare, e riprova quando sei pronto |
| **3** Installa il server di posta | Chiede il nome della posta (`mail.example.com`), che deve portare a questo server, *Solo DNS*. Poi installa e configura MySQL, Postfix, Dovecot, Rspamd, ClamAV, Redis, nginx, PHP, Roundcube, fail2ban e il firewall, uno dopo l'altro. Prima scarica tutti i pacchetti, e su ZFS fa una copia del server com'era: fino a lì non ferma e non cancella niente | SSH, e un `pf.conf` tuo. **Un server di posta che c'è già viene cancellato**, con la sua posta: se l'hai fatto tu, il menu dice quali file e chiede; se è quello del pannello, l'installazione sta nella *Manutenzione*, e chiede anche lei. Un MySQL di cui il pannello non conosce la password di root ferma l'installazione prima che tocchi qualcosa |
| **4** Accendi il pannello | Prima dice che cosa cambia sul server il suo avvio, e perché. Poi lo avvia come servizio di FreeBSD, adesso e ogni volta che il server parte, e lo chiede col suo nome, come farebbe un browser. Poi mostra l'indirizzo e un codice per il primo accesso | La posta e la webmail: funzionano anche col pannello spento |
| **5** Codice di accesso di emergenza | Un codice di 12 cifre che fa entrare l'amministratore che scegli, una volta sola, entro 15 minuti. Resta scritto nel registro delle attività del pannello, e un'email avvisa quell'amministratore | Le sue passkey e la sua email restano come sono |
| **6** Controlla l'installazione | Guarda tutto dall'inizio, e dice che cosa fare per ciò che non va | Non cambia niente |
| **7** Manutenzione | Reinstalla il server di posta da zero; oppure torna al server di prima dell'ultima installazione, e tiene la posta arrivata dopo | Tutte e due dicono che cosa si perde e che cosa resta, e chiedono |

Come ci si muove: frecce e Invio, oppure il numero di una voce; la barra spaziatrice mette e toglie un segno; Tab porta ai
pulsanti; Esc torna indietro senza cambiare niente. Prima di cancellare o reinstallare qualcosa il menu chiede, e la
risposta già selezionata è *No*.

**Passo 2, i certificati e le chiavi.** Incolla quello che mostra Cloudflare, oppure scrivi i percorsi:
`/root/certs/panel-origin.pem` e `/root/certs/panel-origin.key` per il pannello, `/root/certs/webmail-origin.pem` e
`/root/certs/webmail-origin.key` per la webmail. Un certificato per un altro nome, o una chiave che non è la sua, è
rifiutato subito. Ogni nome viene cercato nel DNS: se non c'è, o non è su *Proxy*, il menu ti dice quale record creare,
con l'indirizzo di questo server.

**Passo 3, mentre installa.** Prima di toccare qualcosa guarda che cosa lo fermerebbe a metà: niente rete, disco pieno,
un FreeBSD sbagliato, una cartella che l'utente del pannello non può aprire. Poi scarica tutti i pacchetti: se uno non si
riesce a scaricare si ferma lì, col server com'era. La pagina mostra che cosa è fatto e che cosa
sta facendo. L'installazione non dipende dalla tua connessione: se cade, rientra e apri il menu, e la ritrovi lì. Se una
parte non riesce, la pagina dice che cosa è successo e che cosa fare, e *Riprova* fa ripartire l'installazione
dall'inizio, senza riscaricare i pacchetti che ci sono già. Ogni installazione scrive un registro suo in
`/var/log/daemoxcp-mail/`: la pagina ne mostra il nome.

**Se qualcosa non funziona, adesso o più avanti: 6, Controlla l'installazione.** Ripassa tutto dall'inizio, non cambia
niente, e per ogni cosa che non è come dovrebbe dice perché e che cosa fare. Chiede il pannello col suo nome, passando da
Cloudflare, come farebbe un estraneo: così ti dice anche se altri vedono la tua pagina di accesso. Guarda anche la posta:
se il suo nome porta qui, il DNS inverso, se la porta 25 in uscita è aperta. Lo stesso senza il menu, col pannello acceso
o spento, e nel pannello in *Diagnostica*:

```bash
cd /home/panel && java -jar daemoxcp-mail.jar --check
```

```
 [OK      ] Sistema: FreeBSD 15.1-RELEASE-p8 (aarch64).
 [OK      ] Il nome del pannello: mail1.example.net
 [GUARDA  ] Il certificato del pannello: È autofirmato, nessuna autorità lo
            garantisce: il browser avvisa, e Cloudflare in modalità Full
            (strict) lo rifiuta (errore 526).
            -> Col proxy di Cloudflare: su Cloudflare, SSL/TLS, Origin Server,
               Create Certificate per mail1.example.net. Senza: un certificato
               per mail1.example.net di un'autorità che i browser conoscono.
               Poi menu del terminale, opzione 2.
 [OK      ] Il nome del server di posta: mail.example.com porta a questo
            server.
 [SISTEMA ] DNS inverso: 203.0.113.10: L'indirizzo non ha un DNS inverso.
            Molti server di posta rifiutano la posta di un indirizzo che non
            restituisce il nome del server.
            -> Nel pannello del fornitore imposta il DNS inverso di
               203.0.113.10 su mail.example.com (su Hetzner Cloud: il server,
               Networking).
```

Un'installazione fermata a metà (per un riavvio del server, per esempio) si ritrova nel menu: il numero 3 dice dove si è
fermata, e la fa ripartire.

### Passo 7 — Il primo accesso, e la configurazione dal pannello

1. Apri `https://mail1.example.net:2096`. Nella pagina di accesso scegli **Codice dalla console del server** e
   scrivi il codice di 12 cifre che ti ha mostrato il passo 4 del menu. Vale 15 minuti: il numero 5 ne fa un altro. Il
   pannello ti porta in *Account*.
2. **Passkey.** In *Account* registra una passkey (impronta, volto, PIN del dispositivo o una chiave hardware),
   meglio due su due dispositivi diversi. Da qui in poi entri con una passkey, o con un codice di 6 cifre via email.
   Il codice via email vuole che il server possa spedire posta (porta 25 in uscita, passo 1); fino ad allora, una
   passkey o un codice dalla console.
3. Prova un riavvio, adesso che il server non lo usa ancora nessuno: `shutdown -r now`, e dopo un minuto o due il
   pannello risponde di nuovo da solo. Il passo 4 del menu lo ha reso un servizio di FreeBSD, `daemoxcp_mail`: dalla
   shell, `service daemoxcp_mail status`, `start`, `stop`, `restart`.
4. **Cloudflare** (saltalo se tieni il DNS altrove). Nella pagina *Cloudflare* aggiungi l'account col token del passo 2 (prima **Verifica token**),
   poi sceglilo per il certificato del server di posta.
5. **Let's Encrypt.** Nella pagina *Certificati SSL*, scheda «Let's Encrypt non è pronto: manca acme.sh o il suo account»: scrivi l'email per
   l'account di Let's Encrypt e premi **Installa acme.sh**. Installa il pacchetto di FreeBSD `security/acme.sh`,
   che gira col suo utente `acme`, e crea l'account.
6. **Domini.** In *Domini*, **Aggiungi dominio** per ogni dominio di posta. In *Caselle*, **Aggiungi casella**: la tua,
   dove leggerai quello che scrivono gli altri server. Poi in *DNS* scegli il dominio (*Cambia dominio*, in alto) e premi
   **Configura tutto**:
   - DKIM, SPF, DMARC, autoconfig, i record SRV e MTA-STS;
   - un certificato Let's Encrypt per il nome della posta e i nomi di MTA-STS;
   - `dmarc@`, per i rapporti di DMARC, `postmaster@` e `abuse@`, come alias verso dove vanno già quelli di un altro dominio,
     o verso l'unica casella che c'è.

   Un record SPF, DKIM o DMARC che c'è già non viene mai sovrascritto. Con più caselle e niente da cui copiare, le righe di
   quegli indirizzi sono FALLITE: scegli la casella dei rapporti nella stessa pagina e quella degli altri due in *Domini*, poi
   premi di nuovo **Configura tutto**. Ogni passo ha una riga col suo esito, e una riga FALLITA dice cosa le serve. Senza
   Cloudflare copia i record che mostra la pagina *DNS*, poi *Certificati SSL* per il certificato del nome della posta;
   `postmaster@` e `abuse@` li crea *Domini*.
7. **Il firewall del fornitore.** *Firewall*, scheda **Il firewall del tuo provider**:
   - confronta le sue regole con quelle del passo 1;
   - se nominano gli indirizzi di Cloudflare, metti l'elenco nella regola di pannello e webmail;
   - premi **Ho messo questa lista nel firewall del mio provider**.
8. **Controlla tutto.** *Diagnostica*, **Controlla tutto**: ciò che va guardato viene prima, ognuno col suo passo
   successivo.
9. **Le caselle e un messaggio di prova.** Crea le altre caselle (*Caselle*, **Aggiungi casella**). Poi apri la webmail,
    `https://webmail.example.com:8443`, entra con l'indirizzo completo di una casella e la sua password, manda un
    messaggio a un tuo indirizzo altrove (Gmail, iCloud…) e rispondi da lì. Di solito arrivano tutti e due entro un
    minuto; un messaggio che Rspamd trova dubbio può essere invitato a ripassare qualche minuto dopo
    (greylisting). Per configurare i programmi di posta, vedi [I programmi di posta](#i-programmi-di-posta).

---

## L'uso di tutti i giorni

| Pagina | Cosa ci fai |
|---|---|
| **Home** | lo stato del server a colpo d'occhio, e il DNS ancora da configurare |
| **Domini**, **Caselle**, **Alias** | la posta, compresi gli indirizzi catch-all; da una casella: password, filtri Sieve, risposta automatica, profilo Apple, accesso alla webmail |
| **Coda di posta** | cosa aspetta, perché, e cosa farne |
| **Limiti di invio** | messaggi all'ora e al giorno per casella, destinatari per messaggio, la dimensione massima dei messaggi |
| **Statistiche** | posta mandata e ricevuta per giorno e per dominio, spam, rimbalzi, e l'addestramento antispam da Rspamd |
| **DNS** | i record di ogni dominio, *Configura tutto*, MTA-STS, rotazione DKIM |
| **Certificati SSL** | Let's Encrypt, i certificati del pannello e della webmail, le scadenze |
| **Cloudflare** | account e token, quali zone vede ognuno |
| **Fail2ban**, **Firewall** | jail e ban, politica di pf, paesi, il firewall del fornitore |
| **Aggiornamenti** | FreeBSD, pacchetti, riavvii, il ramo dei pacchetti |
| **Diagnostica** | *Controlla tutto*, col passo successivo per ogni cosa trovata |
| **Log**, **Percorsi di sistema** | cosa scrivono i servizi, e dove sta ogni cosa |
| **Amministratori** | chi può entrare e con quale ruolo; il registro delle attività |
| **Impostazioni**, **Account** | le opzioni del pannello, fra cui IPv4, IPv6 o tutte e due; le tue passkey e le tue sessioni |

---

## I programmi di posta

Ogni casella funziona con qualsiasi programma di posta (Apple Mail, Thunderbird, Outlook, l'app di posta del
telefono) con queste impostazioni:

| | Server | Porta | Sicurezza |
|---|---|---|---|
| Posta in arrivo (IMAP) | `mail.example.com` | 993 | SSL/TLS |
| Posta in uscita (SMTP) | `mail.example.com` | 465, oppure 587 | SSL/TLS sulla 465, STARTTLS sulla 587 |

- **Nome utente**: l'indirizzo completo della casella, per esempio `alice@example.com`, sia per la posta in arrivo
  sia per quella in uscita. **Password**: quella della casella.
- **Apple Mail** (Mac, iPhone, iPad): in *Caselle*, il pulsante *Configurazione dei client* della casella (l'icona del
  telefono), scheda *iPhone/Mac*, **Scarica il profilo**. Aprilo sul dispositivo e l'account si configura da solo. Provato su macOS. È firmato col
  certificato del server di posta quando è quello di Let's Encrypt, e i dispositivi Apple lo mostrano come verificato
  (visto su un iPhone vero);
  col certificato che si fa l'installazione non è firmato, risulta non verificato e si installa lo stesso. Su un iPhone funzionano anche le impostazioni qui
  sopra scritte a mano: provato, in ricezione e in invio.
- **Thunderbird** trova le impostazioni da solo partendo dall'indirizzo, grazie ai record di autoconfig che scrive
  *Configura tutto*. Non ancora provato con un Thunderbird vero.
- **La webmail**: `https://webmail.example.com:8443`, oppure **Apri la webmail** da una casella nel pannello.
- **POP3** (995, SSL/TLS) solo se è acceso in *Impostazioni*.
- Una casella spedisce solo dai suoi indirizzi: il suo e quelli degli alias che puntano a lei.
- Chi usa la posta cambia la sua password dalla webmail: *Impostazioni* → *Password*.

---

## Copie di sicurezza

Il pannello non fa copie di sicurezza del server. Quello che tiene prima di un'installazione o di un aggiornamento sta sullo
stesso disco, e si perde con lui.

**Quelle del fornitore**: molti hanno backup o snapshot di tutta la macchina, da accendere nella loro console. Sono il modo più
semplice di tornare indietro: torna il server intero, com'era.

**Una copia tua**, per il giorno in cui il problema è il fornitore: la posta, i database, le chiavi e la configurazione in un solo
file, su un altro computer. Vuole ZFS, che l'installatore di FreeBSD propone. Sul server, una volta sola, da root:

```bash
cat > /root/mail-copy.sh << 'END'
#!/bin/sh
# Quello che serve per mettere questo server di posta su un altro, sullo standard output
mount -p | awk '$2 ~ "^/(var|usr)$" || $2 ~ "^/(var/vmail|var/db|usr/local)" { print "su un file system suo, nella copia non ci sarebbe: " $2; bad = 1 } END { exit bad }' >&2 || exit 1
s="$(zfs list -H -o name /)@mail-copy"
zfs destroy "$s" 2>/dev/null
zfs snapshot "$s" || exit 1
cd /.zfs/snapshot/mail-copy || exit 1
E=usr/local/etc
tar -czf - --exclude '*.sock' $(ls -d var/vmail var/db/mysql var/db/daemoxcp-mail var/db/rspamd var/db/redis var/db/acme \
  $E/daemoxcp-mail $E/postfix $E/dovecot $E/rspamd $E/redis.conf $E/clamd.conf $E/mysql $E/nginx $E/php.ini $E/php-fpm.conf \
  $E/php-fpm.d $E/fail2ban $E/ssl $E/mail $E/newsyslog.conf.d usr/local/www/roundcube/config \
  etc/pf.conf etc/pf.conf.local etc/pf.anchors etc/mail/aliases 2>/dev/null) \
  -C / $(cd / && ls -d home/panel/database var/mail/sieve 2>/dev/null)
r=$?
cd / && zfs destroy "$s"
exit $r
END
```

Poi, dall'altro computer, ogni volta (può farlo un tuo lavoro programmato, ogni notte):

```bash
ssh root@mail.example.com sh /root/mail-copy.sh > mail-copy.tar.gz && tar -tzf mail-copy.tar.gz > /dev/null && echo "la copia è intera"
```

La posta non si ferma: la copia si prende da uno snapshot di ZFS, il server com'era in un istante, e alla fine lo snapshot se ne
va. **Chi ha questo file ha tutta la posta e tutte le chiavi**: tienilo su un disco cifrato. Una copia mai rimessa è solo una
speranza: provala una volta, su una macchina che poi butti via.

**Per rimetterla**, su un server nuovo:

1. Installa FreeBSD e il pannello come in [Installazione](#installazione): la stessa versione del pannello, e i passi 1, 2, 3 e 4
   del menu con gli stessi nomi.
2. Portaci la copia: `scp mail-copy.tar.gz root@<il nuovo indirizzo>:/root/`
3. Da root, al posto di ciò che l'installazione ha appena fatto:

```bash
cd /
for s in daemoxcp_mail fail2ban nginx php_fpm postfix dovecot rspamd redis clamav_clamd mysql-server; do service $s onestop; done
rm -rf /var/db/mysql
tar -xzpf /root/mail-copy.tar.gz -C / && newaliases && shutdown -r now
```

4. Il server riparte con la sua posta, le sue caselle e le sue password. Se l'indirizzo è cambiato, correggi il DNS (la pagina *DNS*
   del pannello dice che cosa manca) e il nome inverso (PTR) dal fornitore.
5. Manda un messaggio a te stesso e leggilo; poi cancella `/root/mail-copy.tar.gz`.

Può mancare ciò che Rspamd ha imparato negli ultimi minuti prima della copia: Redis lo scrive sul disco ogni tanto.

---

## Tenerlo aggiornato

- **FreeBSD e i programmi della posta**: la pagina *Aggiornamenti*. Dice cosa c'è di nuovo e fa ogni passo in
  ordine, coi suoi controlli. I pacchetti della posta sono bloccati contro un semplice `pkg upgrade`: li aggiorna il
  pannello, uno alla volta, dopo aver controllato che la versione nuova non rompa la posta. Nessun aggiornamento
  resta a metà: se va via la corrente o il pannello si ferma nel mezzo, al riavvio il pannello rimette in ordine
  pacchetti e servizi, poi prosegue da solo con i cambiamenti che hai confermato e nient'altro, una volta, e dice
  com'è finita. Un aggiornamento di FreeBSD lasciato a metà da qualcuno viene finito per primo: finché resta così,
  `freebsd-update` rifiuta ogni patch nuova. I passaggi grossi non vengono ripresi, perché ognuno ha la sua copia e la
  sua strada per tornare indietro: Dovecot alla 2.4, MySQL da 8.0 a 8.4 e il cambio di ramo dei pacchetti.
  La Java su cui gira il pannello è l'ultimo passo di *Aggiorna tutto*: il pannello si ferma per circa un minuto, la
  posta no. Se la Java nuova non funziona, o se il pannello non ci risponde, quella di prima torna da sola al suo posto
  e il pannello riparte su quella: la pagina *Aggiornamenti* dice poi che cosa è successo e perché.
- **Una nuova versione di FreeBSD** (la 15.2 dopo la 15.1): il pannello legge quali versioni ci sono, e fino a quando
  ognuna è supportata, sulla [pagina di FreeBSD](https://www.freebsd.org/security/), una volta al giorno e con *Cerca
  aggiornamenti*. La pagina *Aggiornamenti* propone poi il passaggio, dentro la stessa versione maggiore, e ti
  guida: lo scaricamento della versione nuova è un comando da terminale, il resto è sulla pagina. Una volta partito,
  né un riavvio né la corrente che va via lo lasciano a metà: il server prosegue da solo. La richiesta non dice niente del tuo server (FreeBSD ne vede
  l'indirizzo, come con ogni aggiornamento).
- **Il pannello stesso**: un pulsante. Quando esce una versione nuova, il pannello te lo dice. Una volta al giorno
  legge l'elenco delle release di [DaemoxCP/DaemoxCP-mail](https://github.com/DaemoxCP/DaemoxCP-mail/releases) su
  GitHub. Se una è più nuova del pannello, lo dice, col link alla pagina della release:
  - nella pagina *Home*;
  - nella pagina *Aggiornamenti*, che ha anche *Controlla adesso*;
  - nel rapporto periodico.

  Nella pagina *Aggiornamenti*, *Installa la versione X* (dopo una nuova conferma: la tua passkey, o un codice) avvia
  il programma di aggiornamento, `daemoxcp-mail-update`, in background, staccato dal pannello. La pagina mostra ogni
  passo, aspetta mentre il pannello si riavvia, poi ti chiede di rientrare e dice com'è finita. Prima di toccare
  qualsiasi cosa il programma:
  - scarica la release e controlla la sua firma Ed25519 con la chiave pubblica del progetto, scritta dentro di lui,
    e lo SHA-256 del jar con quello firmato;
  - rifiuta una versione che non sia più nuova di quella in uso;
  - fotografa lo stato del server;
  - tiene un boot environment e una copia del pannello.

  Poi avvia il pannello nuovo due volte e si ferma al primo segno che qualcosa è storto o diverso:
  - il primo avvio può fare solo le migrazioni della versione nuova;
  - il secondo non deve avere più niente da fare.

  Se qualcosa va storto dopo che il jar nuovo è al suo posto, torna da solo il pannello di prima. Un aggiornamento
  riavvia il pannello, quindi si rientra tutti; la posta non si ferma. Dal terminale del server è lo stesso
  programma, con gli stessi controlli:

  ```bash
  daemoxcp-mail-update upgrade
  ```

  `daemoxcp-mail-update rollback` riporta il pannello di prima; `rollback --full` tutto, MySQL compreso, con un
  riavvio, senza perdere la posta. Un jar costruito da te entra con
  `daemoxcp-mail-update upgrade --jar <file> --sha256 <SHA-256>`. La guida completa, con la casella di prova, cosa
  controlla ogni passo e come tornare indietro, è in [`tools/upgrade/README.it.md`](tools/upgrade/README.it.md).

  Un pannello più vecchio della 1.0.3 non ha ancora il programma: scaricalo una volta dalla pagina della release,
  come al [passo 5](#passo-5--il-pannello-e-i-certificati-sul-server), e lancia `sh daemoxcp-mail-update.sh upgrade`.
  Da lì in poi il pannello lo tiene aggiornato a ogni avvio.

  Il controllo giornaliero non scarica niente: una release si scarica solo quando premi *Installa* o lanci il
  programma. Il controllo non manda a GitHub nient'altro che la richiesta stessa (GitHub vede l'indirizzo del
  server). Si spegne dalla pagina *Aggiornamenti*. Un pannello in beta (0.x) viene avvisato anche delle pre-release;
  uno 1.x solo delle release.
- **Gli indirizzi di Cloudflare**: il pannello tiene aggiornato da solo l'elenco di cui si fida, e quello del pf (vedi
  [Rete](#rete)). Quello nel firewall del fornitore è tuo: quando la *Diagnostica* dice che Cloudflare ha cambiato il
  suo elenco, aggiorna lì la regola di pannello e webmail e confermalo nella pagina *Firewall*.

### I test

`tests/` contiene i test del pannello, una classe Java ciascuno, più le prove nel browser con Playwright. Si lanciano a
mano su una macchina FreeBSD di prova prima di ogni release, insieme a un'installazione da zero che segue questo
README: come, in [`tests/README.md`](tests/README.md).

---

## Riferimento

### Comandi

| Comando (da `/home/panel`) | Cosa fa |
|---|---|
| `java -jar daemoxcp-mail.jar` | il menu del terminale |
| `java -jar daemoxcp-mail.jar --check` | tutta l'installazione guardata, con che cosa fare per ciò che non va (da root; non cambia niente) |
| `java -jar daemoxcp-mail.jar --web` | solo il server web, senza menu (quello che esegue il servizio) |
| `java -jar daemoxcp-mail.jar --access-code [nome]` | un codice di accesso monouso di 12 cifre per un amministratore |
| `java -jar daemoxcp-mail.jar --create-admin <nome> <email>` | il primo amministratore, quando non ce n'è nessuno |
| `java -jar daemoxcp-mail.jar --ip-family both\|ipv4\|ipv6\|ipv6out` | IPv4, IPv6, tutte e due, o tutte e due con la posta in IPv6 solo in uscita, come in *Impostazioni*, da root: la strada per tornare indietro quando una scelta ti ha chiuso fuori dal pannello |
| `java -jar daemoxcp-mail.jar --addresses show\|ipv6-off\|ipv4-dhcp` | gli indirizzi del server, da root: vederli, togliere l'IPv6 aggiunto dal pannello (tornano le righe di `rc.conf` di prima), o riprendere l'IPv4 col DHCP |
| `java -jar daemoxcp-mail.jar --empty-folders junk\|trash\|both all\|<casella>...` | svuota *Junk*, *Trash* o tutte e due, in ogni casella attiva o in quelle attive indicate, da root: mostra quanti messaggi cancella e chiede di scrivere quel numero |
| `java -jar daemoxcp-mail.jar --pf-rules` | le regole di pf che il pannello scriverebbe adesso, per chi tiene un `pf.conf` suo (da root; non cambia niente) |
| `java -jar daemoxcp-mail.jar --panel-port everyone\|cloudflare` | la porta del pannello aperta a ogni indirizzo, o solo a quelli di Cloudflare quando il nome del pannello passa dal proxy di Cloudflare, da root: il pf si riscrive subito |
| `service daemoxcp_mail start\|stop\|restart\|status` | il pannello come servizio |
| `daemoxcp-mail-update check\|upgrade\|rollback\|status` | l'aggiornamento del pannello, da root: l'ultima release e la sua firma, la sua installazione (il pulsante *Installa* lancia lo stesso), il ritorno indietro, com'è finito l'ultimo |

I comandi da console vanno lanciati da `/home/panel`: il database del pannello è in `database/` accanto al jar.

Il jar si chiama `daemoxcp-mail.jar`, senza la versione: la versione è dentro, e nella pagina *Home*.

### Il menu del terminale

Che cosa fa ogni numero è nel [Passo 6](#passo-6--il-menu-del-terminale). Si apre col pannello acceso o spento, e aprirlo
non cambia niente sul server.

La *Manutenzione* torna al boot environment preso prima dell'ultima installazione, e riavvia il server dopo aver chiesto:
la posta arrivata dopo resta, il database MySQL (domini, caselle, alias, amministratori) torna a quel momento.

**Torna indietro da qui, o con `daemoxcp-mail-update rollback --full`, non con `bectl activate` scritto a mano.** Un boot
environment contiene tutto `/`, e lì l'installatore di FreeBSD lascia anche la posta (`/var/vmail`) e MySQL (`/var/db/mysql`): i due
comandi ci copiano prima la posta di oggi, `bectl` da solo no. Se l'hai già fatto non è perso niente: la posta sta nell'ambiente che
hai lasciato, e `bectl mount <il suo nome> /mnt` la mostra.

### In caso di emergenza, dal terminale del server

Cosa fare quando il pannello non si raggiunge o non riesci a entrare. Tutto qui si fa da root via SSH. Se non risponde
nemmeno SSH, forse il tuo indirizzo è bloccato: il blocco per gli accessi sbagliati al pannello e quello per i blocchi
ripetuti chiudono ogni porta, anche quella di SSH se la pagina *Fail2ban* non lo lascia fuori, come fanno le installazioni
nuove. Una sessione SSH già aperta continua, se il blocco non è stato fatto a mano:
usa quella. Altrimenti entra da un altro indirizzo (la
connessione di un telefono) o dalla console del fornitore, e toglilo con `fail2ban-client unban <indirizzo>`:
l'indirizzo è quello che mostra `fail2ban-client banned`, e con IPv6 il blocco di uno tiene fuori tutto il suo /64. Uno messo a mano da un
amministratore si toglie togliendo la sua riga da `/var/db/daemoxcp-mail/permaban.list`. I comandi che cominciano con
`java` si lanciano dalla cartella del pannello, `/home/panel`, col pannello acceso o spento.

| Cosa è successo | Cosa fare |
|---|---|
| **Non sai che cosa non va** | `cd /home/panel && java -jar daemoxcp-mail.jar --check` guarda tutto, dal server a ciò che vede un estraneo passando da Cloudflare, e dice che cosa fare |
| **Il pannello non si apre, e il suo nome passa da Cloudflare**: il nome è cambiato, il proxy di Cloudflare è stato spento, o Cloudflare non funziona, quindi il pf, che fa entrare la porta del pannello solo da Cloudflare, ti tiene fuori | `cd /home/panel && java -jar daemoxcp-mail.jar --panel-port everyone` fa entrare subito ogni indirizzo. Sistema quello che serve dal pannello, poi riaccendila: `java -jar daemoxcp-mail.jar --panel-port cloudflare` (o l'interruttore in *Diagnostica*). Con MySQL fermo si salva solo la scelta, e il comando dice come aprire la porta nel frattempo |
| **Cloudflare mostra la sua pagina di blocco**: il tuo indirizzo è cambiato e non è più nel tuo elenco su Cloudflare | non sul server: aggiungi l'indirizzo nuovo all'elenco nella dashboard di Cloudflare (*Configurations* › *Lists*), che raggiungi da ovunque |
| **Non riesci a entrare**: la passkey è persa, il codice per email non arriva | `cd /home/panel && java -jar daemoxcp-mail.jar --access-code` (o `--access-code <nome>` per un amministratore preciso): un codice monouso per la pagina di accesso, *Codice dalla console del server*. Lo stesso comando dà il codice quando un'azione pericolosa chiede di confermare chi sei |
| **Il pannello non risponde più dopo aver scelto solo IPv4 o solo IPv6** | `cd /home/panel && java -jar daemoxcp-mail.jar --ip-family both` |
| **Il pannello non risponde più dopo un passo di *Indirizzi del server*** | `cd /home/panel && java -jar daemoxcp-mail.jar --addresses show`, poi `--addresses ipv6-off` o `--addresses ipv4-dhcp`. Senza rete, la console web del fornitore raggiunge comunque il server |
| **Il pannello non risponde proprio** | `service daemoxcp_mail status`, poi `service daemoxcp_mail restart`. Cosa ha fatto è nel suo registro: `tail -n 50 /var/db/daemoxcp-mail/panel.log` |
| **Un aggiornamento del pannello è andato male** | `daemoxcp-mail-update status` dice com'è finito. Il pannello di prima: `daemoxcp-mail-update rollback`. Tutto com'era, MySQL compreso: `daemoxcp-mail-update rollback --full`, poi `shutdown -r now`. Vedi [tools/upgrade/README.it.md](tools/upgrade/README.it.md) |
| **Una reinstallazione dal menu è andata male** | il menu del terminale, *Manutenzione*: il boot environment preso prima, poi un riavvio dopo aver chiesto. La posta arrivata dopo resta; il database MySQL (domini, caselle, alias) torna a quel momento |
| **Junk o Trash hanno riempito le caselle** | `cd /home/panel && java -jar daemoxcp-mail.jar --empty-folders junk all` (o `trash`, `both`, o le caselle per nome): dice quanti messaggi cancella e chiede di scrivere quel numero |
| **La pagina *Fail2ban* dice che fail2ban rifiuta la sua configurazione** | uno sbaglio in un file cambiato a mano: la frase riporta le parole di fail2ban, con il file e la riga. Correggilo, poi `service fail2ban start`; `fail2ban-client -t` dice la stessa cosa dal terminale. Intanto nessuno viene bloccato in automatico, e i blocchi fatti a mano restano |
| **Il pf sembra bloccare qualcosa che non dovrebbe** | `pfctl -sr` mostra le regole in uso; il pannello tiene accanto a lui le ultime dieci copie dell'`/etc/pf.conf` che ha sostituito, come `/etc/pf.conf.bak.<momento>`. `pfctl -d` spegne il pf per il momento e `pfctl -e` lo riaccende: riaccendilo tu, perché il pannello lascia com'è un pf che qualcuno ha spento |
| **Ti serve il menu del terminale** (cambiare nome, porta o certificato del pannello) | `cd /home/panel && java -jar daemoxcp-mail.jar`, col pannello acceso o spento. Se cambi qualcosa che lui legge solo all'avvio, il menu ti propone di riavviarlo |

### Dove stanno le cose

| Percorso | Cosa |
|---|---|
| `/home/panel/` | il jar, `database/` (la configurazione del pannello), `install_scripts/` |
| `/usr/local/etc/daemoxcp-mail/` | i segreti del pannello |
| `/var/db/daemoxcp-mail/` | lo stato del pannello: i suoi registri `panel.log` e `panel-web.log` (oltre 10 MB copiati in `.1` e svuotati), i lavori, i rapporti, i pacchetti bloccati, i file pubblici di MTA-STS |
| `/var/log/daemoxcp-mail/` | i registri delle installazioni, e quello del menu del terminale, `menu.log` |
| `/var/log/daemoxcp-mail-auth.log` | gli accessi, per fail2ban |
| `/var/log/nginx/` | i registri di nginx: la webmail, gli indirizzi pubblici. Il pannello li fa ruotare ogni notte, 14 tenuti, a meno che non lo faccia già un tuo file di newsyslog |
| `/usr/local/etc/rc.d/daemoxcp_mail` | il servizio |
| `/usr/local/etc/postfix/`, `/usr/local/etc/dovecot/`, `/usr/local/etc/rspamd/` | i servizi della posta, come se li aspetta FreeBSD |
| `/usr/local/www/roundcube/` | la webmail |
| `/var/vmail/<dominio>/<utente>/` | le caselle |

### Porte

| Porta | Servizio | Aperta a |
|---|---|---|
| 22 | SSH (il pannello non ne cambia mai la configurazione) | il tuo indirizzo |
| 25 | SMTP | tutti |
| 465, 587 | invio SMTP (TLS, STARTTLS) | tutti |
| 143, 993 | IMAP (STARTTLS, TLS) | tutti |
| 110, 995 | POP3, solo se acceso | tutti |
| 80, 443 | certificati, MTA-STS | tutti |
| 2096 | il pannello | solo Cloudflare (dal fornitore; anche nel pf, quando il suo nome passa da Cloudflare); senza Cloudflare, il tuo indirizzo |
| 8443 | la webmail | solo Cloudflare (dal fornitore); senza Cloudflare, tutti |
| 3306, 11332–11334, 53 | MySQL, Rspamd, il risolutore | il server stesso |

### Lingue

Il pannello parla italiano e inglese. Usa, in quest'ordine:

1. la lingua scelta col globo nella barra in alto, salvata con l'account (ti segue su ogni browser);
2. quella scelta prima di entrare;
3. la lingua preferita dal browser, fra quelle del pannello;
4. l'inglese.

Ogni testo dell'interfaccia sta in `src/main/resources/lang/`, un file per lingua col suo codice ISO 639-1
(`it.json`, `en.json`): chiavi piatte, nessun testo nelle pagine o nel codice. Una lingua nuova è un file nuovo:

1. Copia `en.json` col codice nuovo, per esempio `es.json`, e traduci i valori. Lascia come sono le chiavi e i
   `{valori}` fra graffe. I testi `.html` possono usare solo `<strong>`, `<em>`, `<code>`, `<kbd>` e `<br>`.
2. Le forme del plurale. Un testo con un numero ha `chiave.one` e `chiave.other`. Una lingua con più forme
   aggiunge quelle che le dà CLDR (`chiave.few`, `chiave.many`…). Il pannello sceglie la forma con le regole di
   CLDR: `I18n.pluralCategory` sul server, `Intl.PluralRules` nel browser. Per una lingua che non è in
   `I18n.PLURAL_RULES` prima va scritta lì la sua regola.
3. Ricostruisci il jar (`tools/build-jar.sh`) e fai girare `I18nTest` e `layout-browser-test.js`
   ([tests/README.md](tests/README.md)). Rifiutano una chiave che l'italiano non ha, un `{valore}` che manca e una
   forma del plurale che la lingua non ha.

Al riavvio la lingua è nell'elenco del globo, in alto a destra in ogni pagina e in quella di accesso, scritta
nella sua lingua (*Español*, *Français*). Il file può essere parziale: un testo che manca si vede in inglese,
poi in italiano. Le date nelle pagine seguono la lingua.

La console (il menu a schermo e i comandi come `--access-code` o `--ip-family`) gira da root e non sa chi c'è davanti
al terminale. Prende, in quest'ordine:

1. `--lang it` (o `en`), per un comando: `java -jar daemoxcp-mail.jar --lang it --access-code`;
2. la lingua scelta nel menu del terminale: la chiede la prima volta che si apre, e con **L** si cambia;
3. la lingua del terminale: la prima impostata fra `LC_ALL`, `LC_MESSAGES` e `LANG`, se è una lingua del pannello
   (`it_IT.UTF-8`, `en_US.UTF-8`). Il `C.UTF-8` predefinito di FreeBSD non è una lingua;
4. per un comando che riguarda un amministratore (`--access-code nome`), la lingua che quell'amministratore ha scelto
   nel pannello;
5. la lingua del pannello: quella scelta dal primo amministratore attivo;
6. l'inglese.

I pulsanti delle finestre del menu vengono da Lanterna, che ha le sue traduzioni; quelle italiane stanno in
`src/main/resources/multilang/lanterna-ui_it.properties`, e una lingua nuova può volere il suo file anche lì. I
log e i registri delle operazioni restano in inglese, uguali per tutti.

`FixedTextsTest` tiene vero tutto questo: un testo fisso in una pagina, in uno script, in un attributo, in una
risposta del server o in una finestra della console la fa fallire.

> [!NOTE]
> Le lingue da destra a sinistra (arabo, ebraico, persiano…) vogliono una cornice che ancora non c'è:
> `dir="rtl"`, la versione RTL di Bootstrap e le icone specchiate. Fino ad allora le prove le rifiutano.

---

## Se qualcosa non va

Comincia da **Diagnostica › Controlla tutto**: legge l'intero server e dice cosa non va e cosa fare, in ordine di
importanza. Se il pannello non si apre, `java -jar daemoxcp-mail.jar --check` da `/home/panel` guarda l'installazione dal
terminale, passo per passo. Poi:

| Sintomo | Dove guardare |
|---|---|
| la posta non esce | *Diagnostica*, «Posta in uscita (porta 25)»: quasi sempre il fornitore blocca ancora la 25; poi il DNS inverso |
| la posta non arriva | il record MX, la *Coda di posta*, `/var/log/maillog` |
| dall'altra parte la posta finisce nello spam | *DNS*: DKIM, SPF e DMARC a posto (*Configura tutto*); il DNS inverso dell'indirizzo del server è il nome della posta |
| un programma di posta non entra | il nome utente è l'indirizzo completo; *Fail2ban*: l'indirizzo può essere bannato; la casella può essere disattivata |
| la webmail o il pannello non si aprono, con Cloudflare | il nome è in **Proxy** su Cloudflare, SSL/TLS è **Full (strict)**, e il firewall del fornitore lascia arrivare gli indirizzi di Cloudflare sulla 2096 e sulla 8443 |
| il pannello non si apre dopo che il suo nome è cambiato, o dopo aver spento il proxy di Cloudflare | da root, da `/home/panel`: `java -jar daemoxcp-mail.jar --panel-port everyone`, poi `--panel-port cloudflare` quando è a posto ([In caso di emergenza](#in-caso-di-emergenza-dal-terminale-del-server)) |
| la webmail o il pannello risponde «403», o dice che il tuo indirizzo è bannato | un ban tiene fuori il tuo indirizzo: [In caso di emergenza](#in-caso-di-emergenza-dal-terminale-del-server) |
| il pannello non risponde | `service daemoxcp_mail status`, poi `/var/db/daemoxcp-mail/panel.log` |
| «Misdirected request» (421) | il pannello è stato chiamato per IP o con un altro nome: usa il suo nome |
| il codice di 12 cifre è scaduto, o si è perso | uno nuovo, da `/home/panel`: `java -jar daemoxcp-mail.jar --access-code [nome]` (il nome quando gli amministratori sono più d'uno) |
| il codice via email non arriva | il server non riesce ancora a spedire (porta 25 in uscita): entra con una passkey o con un codice dalla console |
| sono usciti tutti dal pannello | il pannello è ripartito (un aggiornamento, un riavvio): chiude tutte le sessioni, apposta |
| nessun amministratore riesce a entrare | `java -jar daemoxcp-mail.jar --access-code [nome]` da `/home/panel` |
| il pannello non risponde più dopo aver scelto solo IPv4 o solo IPv6 | da root, da `/home/panel`: `java -jar daemoxcp-mail.jar --ip-family both` |
| il pannello non risponde più dopo un passo di *Indirizzi del server* | da root, da `/home/panel`: `java -jar daemoxcp-mail.jar --addresses show`, poi `--addresses ipv6-off` o `--addresses ipv4-dhcp`; la console web del provider funziona anche senza rete |

---

## Sostieni il progetto

Accetto donazioni, da questi link:

- [Offrimi un caffè](https://buymeacoffee.com/pietrogdamico)
- [PayPal](https://www.paypal.com/paypalme/pietrogdamico28)
- [Patreon](https://www.patreon.com/cw/pietrogdamico)

**Bug e richieste** vanno nelle [Issues](../../issues) di questo repository.

**Domande, idee e aiuto**: il [gruppo Telegram](https://t.me/DaemoxCPchat). Le novità del progetto: il
[canale Telegram](https://t.me/DaemoxCP). Non scriverci mai password, codici di accesso, chiavi private o l'indirizzo del
tuo server.

---

## Autore e licenza

**Created by Pietro Giuseppe D'Amico.**

Copyright © 2025–2026 Pietro Giuseppe D'Amico.

DaemoxCP Mail è software libero, distribuito con la **GNU Affero General Public License, solo versione 3**
([LICENSE](LICENSE)). Puoi usarlo, studiarlo, modificarlo e condividerlo. Se distribuisci una versione modificata, o
la fai usare ad altri attraverso la rete, devi dare loro il suo codice sorgente con la stessa licenza, insieme a
questa nota di copyright.

Le note che i titolari dei marchi chiedono, parola per parola:

FreeBSD is a registered trademark of The FreeBSD Foundation. Redis is a registered trademark of Redis Ltd. Any rights
therein are reserved to Redis Ltd. Cloudflare, the Cloudflare logo, and Cloudflare Workers are trademarks and/or
registered trademarks of Cloudflare, Inc. in the United States and other jurisdictions. Linux® is the registered
trademark of Linus Torvalds in the U.S. and other countries.

Le note di tutti gli altri titolari sono in [TRADEMARKS.md](TRADEMARKS.md): DaemoxCP non è affiliato a nessuno
di loro, né sponsorizzato o approvato da loro, e non mostra nessuno dei loro loghi. Le librerie che il pannello
contiene mantengono le loro licenze, elencate con i loro testi in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Il 😈 è
una semplice emoji, un omaggio al BSD Daemon: il disegno ufficiale del BSD Daemon è © Marshall Kirk McKusick e qui
non è incluso. Tutti gli altri programmi che DaemoxCP Mail installa appartengono ai loro autori, con la loro
licenza.
