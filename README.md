# Mio Antivirus

Antivirus per Windows. Creatore del programma: CyberLexxio.

## Installazione

Scarica [MioAntivirus_Setup.exe](https://github.com/CyberLexxio/mio-antivirus/raw/main/MioAntivirus_Setup.exe) e avvialo. Serve la connessione a internet.

## Aggiornamenti

Il programma si aggiorna da solo: quando lo apri (e ogni due ore mentre è acceso) cerca una versione
nuova, accetta soltanto quelle firmate con la chiave dell'autore, la installa e si riavvia da solo.
Se sta facendo una scansione o un aggiornamento, prima li finisce.

Il riavvio automatico c'è dalla 11.0. Chi ha una versione più vecchia può scaricare e avviare di nuovo
il setup, oppure chiudere il programma dall'icona vicino all'orologio («Esci») e riaprirlo.

## Segnalazioni

Se qualcosa non va: scheda Info, «Invia segnalazione». Il tuo messaggio e il registro del programma
arrivano all'autore; prima di inviare vedi il testo. Non viene inviato nessun file.

Dalla 11.1, per correggere i falsi allarmi, anche i file sospetti o messi in quarantena vengono
segnalati in automatico all'autore: parte l'impronta del file con pochi dati (dimensione, nome solo per
programmi e librerie, genere di cartella, motore e motivo, firma, prodotto e azienda scritti nel file),
mai il file, il percorso o il nome utente. La prima volta un avviso nella Home lo spiega, e finché non è
comparso non parte niente; si spegne da lì o in Strumenti, «Segnala rilevamenti».

## Falsi allarmi

L'elenco `falsi_allarmi.json` contiene le impronte dei file controllati dall'autore e risultati puliti.
È firmato con la stessa chiave degli aggiornamenti e il programma lo scarica da solo.

Non sostituisce la protezione di Windows, che va lasciata attiva.
