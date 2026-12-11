"""Single source of truth: check_id -> severity, NIS2 article, business impact, remediation.

Articles refer to Art. 21(2) of Directive (EU) 2022/2555 (NIS2).
Business impact texts are written for a non-technical SME owner.
"""

import logging
from dataclasses import dataclass

from app.models.enums import Severity
from app.scanner.base import FindingDraft

logger = logging.getLogger(__name__)

NIS2_ARTICLES: dict[str, str] = {
    "Art. 21.2.a": "Analisi dei rischi e sicurezza dei sistemi informativi",
    "Art. 21.2.e": "Sicurezza nell'acquisizione, sviluppo e manutenzione dei sistemi",
    "Art. 21.2.f": "Valutazione dell'efficacia delle misure di gestione del rischio",
    "Art. 21.2.g": "Igiene informatica di base e formazione",
    "Art. 21.2.h": "Crittografia e cifratura",
    "Art. 21.2.i": "Controllo degli accessi e gestione degli asset",
}


@dataclass(frozen=True)
class CatalogEntry:
    title: str
    severity: Severity
    article: str
    business_impact: str
    remediation_steps: tuple[str, ...]

    @property
    def article_title(self) -> str:
        return NIS2_ARTICLES[self.article]


@dataclass(frozen=True)
class MaterializedFinding:
    plugin: str
    check_id: str
    title: str
    severity: Severity
    nis2_article: str
    nis2_article_title: str
    business_impact: str
    remediation_steps: list[str]
    evidence: dict[str, object]
    asset: str


C, H, M, L, I = Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO  # noqa: E741
A, E, F, G, HH, AC = (
    "Art. 21.2.a", "Art. 21.2.e", "Art. 21.2.f", "Art. 21.2.g", "Art. 21.2.h", "Art. 21.2.i",
)  # fmt: skip

_SPOOF = (
    "Chiunque può inviare email che sembrano provenire dalla vostra azienda: è la tecnica "
    "più usata per truffe ai clienti (falsi IBAN, finte fatture) e per il phishing verso i "
    "dipendenti. Il danno è economico e reputazionale."
)
_DMARC_STEPS = (
    "Elencare tutti i servizi che inviano email per conto del dominio (posta aziendale, "
    "gestionale, newsletter, PEC).",
    "Pubblicare un record TXT su _dmarc.<dominio>: "
    '"v=DMARC1; p=none; rua=mailto:dmarc@<dominio>" per iniziare a raccogliere i report.',
    "Analizzare i report per 2-4 settimane e allineare SPF/DKIM dei mittenti legittimi.",
    "Passare a p=quarantine e infine a p=reject.",
)

CATALOG: dict[str, CatalogEntry] = {
    # ---------------------------------------------------------------- Email
    "EMAIL.SPF.MISSING": CatalogEntry(
        "Record SPF assente",
        H,
        G,
        _SPOOF,
        (
            "Identificare i server e i servizi autorizzati a inviare email per il dominio.",
            'Pubblicare un record TXT sul dominio, es. "v=spf1 include:<provider> -all".',
            'Se il dominio non invia email, pubblicare "v=spf1 -all".',
            "Verificare il record con uno strumento di test SPF.",
        ),
    ),
    "EMAIL.SPF.MULTIPLE": CatalogEntry(
        "Più record SPF pubblicati",
        M,
        G,
        "Con più record SPF i server di posta considerano la configurazione non valida: le "
        "vostre email possono finire in spam e la protezione anti-falsificazione non funziona.",
        (
            "Unire tutti i meccanismi in un unico record TXT che inizia con v=spf1.",
            "Eliminare i record SPF duplicati dal DNS.",
        ),
    ),
    "EMAIL.SPF.PASS_ALL": CatalogEntry(
        "SPF autorizza qualunque mittente (+all)",
        C,
        G,
        "La configurazione attuale dichiara esplicitamente che qualsiasi server al mondo può "
        "inviare email a nome vostro. " + _SPOOF,
        (
            'Sostituire immediatamente "+all" con "-all" (o "~all" in fase di test).',
            "Verificare che tutti i mittenti legittimi siano elencati nel record.",
        ),
    ),
    "EMAIL.SPF.NEUTRAL_ALL": CatalogEntry(
        "SPF in modalità neutrale (?all)",
        M,
        G,
        "Il record SPF non indica cosa fare con i mittenti non autorizzati: la protezione "
        "contro le email falsificate è di fatto disattivata.",
        ('Sostituire "?all" con "~all" e poi con "-all" dopo aver verificato i mittenti.',),
    ),
    "EMAIL.SPF.NO_ALL": CatalogEntry(
        'SPF senza regola finale "all"',
        M,
        G,
        "Il record SPF non specifica come trattare i mittenti non elencati: i destinatari "
        "potrebbero accettare email falsificate.",
        ('Aggiungere "-all" (o "~all") come ultimo meccanismo del record SPF.',),
    ),
    "EMAIL.SPF.SOFTFAIL": CatalogEntry(
        "SPF in modalità softfail (~all)",
        L,
        G,
        "Le email falsificate vengono solo segnalate come sospette e non rifiutate. È "
        "accettabile se accompagnato da una policy DMARC restrittiva.",
        (
            "Assicurarsi che DMARC sia impostato a quarantine o reject.",
            'Valutare il passaggio a "-all" una volta verificati tutti i mittenti.',
        ),
    ),
    "EMAIL.SPF.TOO_MANY_LOOKUPS": CatalogEntry(
        "SPF supera il limite di 10 lookup DNS",
        M,
        G,
        "Il record SPF è troppo complesso: molti server di posta lo considerano non valido "
        "e le email legittime possono essere respinte o finire in spam.",
        (
            "Ridurre gli include non più utilizzati.",
            'Valutare servizi di "SPF flattening" o sottodomini dedicati per i mittenti massivi.',
        ),
    ),
    "EMAIL.DMARC.MISSING": CatalogEntry("Record DMARC assente", H, G, _SPOOF, _DMARC_STEPS),
    "EMAIL.DMARC.INVALID": CatalogEntry(
        "Record DMARC non valido",
        M,
        G,
        "Il record DMARC è presente ma non interpretabile: i destinatari lo ignorano e il "
        "dominio resta esposto alla falsificazione.",
        ('Correggere la sintassi: un solo record "v=DMARC1; p=...;" su _dmarc.<dominio>.',),
    ),
    "EMAIL.DMARC.POLICY_NONE": CatalogEntry(
        "DMARC in sola osservazione (p=none)",
        M,
        G,
        "DMARC è attivo ma non blocca nulla: le email falsificate a nome dell'azienda "
        "raggiungono comunque clienti e fornitori.",
        _DMARC_STEPS[2:],
    ),
    "EMAIL.DMARC.POLICY_QUARANTINE": CatalogEntry(
        "DMARC in quarantena (p=quarantine)",
        L,
        G,
        "Buon livello di protezione: le email falsificate finiscono in spam. Il livello "
        "massimo (reject) le blocca del tutto.",
        ("Dopo aver verificato i report, impostare p=reject.",),
    ),
    "EMAIL.DMARC.NO_RUA": CatalogEntry(
        "DMARC senza indirizzo per i report (rua)",
        L,
        G,
        "Senza report non sapete chi sta inviando email a vostro nome, né se qualcuno sta "
        "tentando di impersonare l'azienda.",
        ('Aggiungere "rua=mailto:dmarc@<dominio>" al record DMARC e monitorare i report.',),
    ),
    "EMAIL.DMARC.PARTIAL_PCT": CatalogEntry(
        "DMARC applicato solo a una parte delle email (pct<100)",
        L,
        G,
        "La policy DMARC protegge solo una percentuale dei messaggi: il resto delle email "
        "falsificate non viene bloccato.",
        ("Portare il parametro pct a 100 (o rimuoverlo).",),
    ),
    "EMAIL.DKIM.NOT_FOUND": CatalogEntry(
        "Firma DKIM non rilevata sui selettori comuni",
        M,
        G,
        "Senza firma digitale DKIM i destinatari non possono verificare che le vostre email "
        "siano autentiche e non alterate; la consegna e la reputazione ne risentono.",
        (
            "Attivare DKIM nel pannello del provider di posta (Microsoft 365, Google Workspace, ...).",
            "Pubblicare il record TXT <selettore>._domainkey.<dominio> fornito dal provider.",
            "Nota: se usate un selettore personalizzato, verificate manualmente la sua presenza.",
        ),
    ),
    "EMAIL.MX.NONE": CatalogEntry(
        "Nessun server di posta (MX) configurato",
        I,
        G,
        "Il dominio non riceve email. Se non viene usato per la posta, è comunque consigliato "
        "dichiararlo esplicitamente per evitare che venga usato per truffe.",
        ('Pubblicare "v=spf1 -all" e "v=DMARC1; p=reject;" per i domini che non inviano email.',),
    ),
    # ---------------------------------------------------------------- TLS
    "TLS.HTTPS.UNAVAILABLE": CatalogEntry(
        "Sito non raggiungibile in HTTPS",
        H,
        HH,
        "Il sito non offre una connessione cifrata: dati inseriti dai visitatori (form, "
        'credenziali) possono essere intercettati e i browser mostrano l\'avviso "Non sicuro".',
        (
            "Installare un certificato TLS (es. gratuito con Let's Encrypt o tramite l'hosting).",
            "Abilitare HTTPS sulla porta 443 e reindirizzare tutto il traffico HTTP.",
        ),
    ),
    "TLS.CERT.EXPIRED": CatalogEntry(
        "Certificato TLS scaduto",
        C,
        HH,
        "Il sito mostra un errore di sicurezza bloccante ai visitatori: clienti persi, "
        "immagine danneggiata e servizi online di fatto non utilizzabili.",
        (
            "Rinnovare subito il certificato presso l'hosting o la Certification Authority.",
            "Configurare il rinnovo automatico (es. ACME/Let's Encrypt).",
            "Attivare un monitoraggio delle scadenze con avviso almeno 30 giorni prima.",
        ),
    ),
    "TLS.CERT.EXPIRES_14D": CatalogEntry(
        "Certificato TLS in scadenza entro 14 giorni",
        H,
        HH,
        "Tra pochi giorni il sito mostrerà un errore di sicurezza ai visitatori se il "
        "certificato non verrà rinnovato.",
        ("Rinnovare il certificato ora.", "Configurare il rinnovo automatico."),
    ),
    "TLS.CERT.EXPIRES_30D": CatalogEntry(
        "Certificato TLS in scadenza entro 30 giorni",
        M,
        HH,
        "Il certificato scadrà entro un mese: pianificate il rinnovo per evitare interruzioni.",
        ("Pianificare il rinnovo.", "Verificare che il rinnovo automatico sia attivo."),
    ),
    "TLS.CERT.HOSTNAME_MISMATCH": CatalogEntry(
        "Certificato non valido per il dominio",
        H,
        HH,
        "Il certificato appartiene a un altro nome: i browser mostrano un avviso e gli utenti "
        "potrebbero abituarsi a ignorarlo, diventando vulnerabili a siti falsi.",
        ("Emettere un certificato che includa il dominio (e il www) tra i nomi validi (SAN).",),
    ),
    "TLS.CERT.UNTRUSTED": CatalogEntry(
        "Certificato non attendibile",
        H,
        HH,
        "Il certificato non è emesso da un'autorità riconosciuta (o la catena è incompleta): "
        "i visitatori vedono un avviso di sicurezza.",
        (
            "Sostituire certificati autofirmati con uno emesso da una CA pubblica.",
            "Installare sul server anche i certificati intermedi (catena completa).",
        ),
    ),
    "TLS.PROTOCOL.TLS10": CatalogEntry(
        "Protocollo obsoleto TLS 1.0 abilitato",
        H,
        HH,
        "Il server accetta un protocollo di cifratura vecchio di oltre 20 anni con debolezze "
        "note: non è conforme alle buone pratiche richieste da NIS2 e dagli standard di settore.",
        (
            "Disabilitare TLS 1.0 nella configurazione del web server / bilanciatore / CDN.",
            "Lasciare abilitati solo TLS 1.2 e TLS 1.3.",
        ),
    ),
    "TLS.PROTOCOL.TLS11": CatalogEntry(
        "Protocollo obsoleto TLS 1.1 abilitato",
        M,
        HH,
        "Il server accetta un protocollo deprecato dal 2021: va disattivato per rispettare "
        "gli standard di cifratura attuali.",
        ("Disabilitare TLS 1.1 e mantenere solo TLS 1.2 e 1.3.",),
    ),
    "TLS.PROTOCOL.NO_TLS12": CatalogEntry(
        "TLS 1.2/1.3 non negoziati",
        H,
        HH,
        "Il server non usa i protocolli di cifratura moderni: la riservatezza delle "
        "comunicazioni non è garantita.",
        ("Aggiornare il web server e abilitare TLS 1.2 e TLS 1.3.",),
    ),
    "TLS.HTTP.NO_REDIRECT": CatalogEntry(
        "HTTP non reindirizzato su HTTPS",
        M,
        HH,
        "Chi visita il sito digitando l'indirizzo senza https resta su una connessione non "
        "cifrata, esposta a intercettazione e manipolazione.",
        ("Configurare un redirect permanente (301) da http:// a https:// per tutte le pagine.",),
    ),
    # ---------------------------------------------------------------- HTTP headers
    "HTTP.UNREACHABLE": CatalogEntry(
        "Sito HTTPS non raggiungibile per l'analisi degli header",
        I,
        E,
        "Non è stato possibile analizzare le protezioni del sito web.",
        ("Verificare che il sito sia online e raggiungibile in HTTPS.",),
    ),
    "HTTP.HSTS.MISSING": CatalogEntry(
        "Header Strict-Transport-Security (HSTS) assente",
        M,
        HH,
        "Il browser non viene obbligato a usare sempre la connessione cifrata: un attaccante "
        "su una rete Wi-Fi pubblica può dirottare i visitatori su una versione non protetta.",
        (
            'Aggiungere l\'header "Strict-Transport-Security: max-age=31536000; includeSubDomains".',
            "Verificare prima che tutti i sottodomini supportino HTTPS.",
        ),
    ),
    "HTTP.HSTS.SHORT_MAX_AGE": CatalogEntry(
        "HSTS con durata troppo breve",
        L,
        HH,
        "La protezione HSTS scade troppo presto e lascia finestre di esposizione.",
        ("Impostare max-age di almeno 15552000 secondi (6 mesi), ideale 31536000.",),
    ),
    "HTTP.CSP.MISSING": CatalogEntry(
        "Header Content-Security-Policy assente",
        M,
        E,
        "Senza CSP, se il sito subisce un'iniezione di codice (es. tramite un plugin "
        "vulnerabile) gli script malevoli possono rubare dati dei visitatori.",
        (
            "Definire una policy iniziale in modalità report-only per individuare le risorse usate.",
            "Applicare una policy restrittiva (default-src 'self' e domini necessari).",
        ),
    ),
    "HTTP.XFO.MISSING": CatalogEntry(
        "Protezione anti-clickjacking assente",
        M,
        E,
        "Il sito può essere incorporato in pagine di terzi per ingannare gli utenti e "
        "fargli compiere azioni non volute (clickjacking).",
        ('Aggiungere "X-Frame-Options: DENY" o la direttiva CSP "frame-ancestors \'self\'".',),
    ),
    "HTTP.XCTO.MISSING": CatalogEntry(
        "Header X-Content-Type-Options assente",
        L,
        E,
        "Il browser può interpretare file in modo errato, facilitando alcuni attacchi.",
        ('Aggiungere "X-Content-Type-Options: nosniff".',),
    ),
    "HTTP.REFERRER.MISSING": CatalogEntry(
        "Header Referrer-Policy assente",
        L,
        E,
        "Indirizzi di pagine interne (che possono contenere dati) vengono inviati a siti terzi.",
        ('Aggiungere "Referrer-Policy: strict-origin-when-cross-origin".',),
    ),
    "HTTP.SERVER.VERSION_DISCLOSED": CatalogEntry(
        "Versione del software server esposta",
        L,
        E,
        "Il sito rivela quale software e versione utilizza, aiutando un attaccante a "
        "cercare vulnerabilità note.",
        (
            "Nascondere la versione negli header Server / X-Powered-By.",
            "Mantenere aggiornato il software del server.",
        ),
    ),
    # ---------------------------------------------------------------- Exposure
    "EXPOSURE.CT.UNAVAILABLE": CatalogEntry(
        "Enumerazione sottodomini non disponibile",
        I,
        A,
        "Il servizio pubblico Certificate Transparency non ha risposto: l'inventario dei "
        "sottodomini potrebbe essere incompleto.",
        ("Ripetere la scansione più tardi.",),
    ),
    "EXPOSURE.SUBDOMAINS.DISCOVERED": CatalogEntry(
        "Sottodomini pubblicamente individuabili",
        I,
        A,
        "Questi indirizzi sono visibili a chiunque nei registri pubblici dei certificati: "
        "ognuno è un potenziale punto di ingresso da tenere sotto controllo.",
        (
            "Verificare che ogni sottodominio sia ancora in uso e abbia un responsabile.",
            "Dismettere i sottodomini non più necessari.",
        ),
    ),
    "EXPOSURE.SUBDOMAINS.SENSITIVE": CatalogEntry(
        "Sottodomini potenzialmente sensibili esposti",
        L,
        A,
        "Esistono sottodomini con nomi tipici di ambienti di test, amministrazione o accesso "
        "remoto: spesso sono meno protetti e sono i primi bersagli degli attaccanti.",
        (
            "Verificare che ambienti di test/staging non siano accessibili da Internet.",
            "Proteggere pannelli di amministrazione e VPN con MFA e restrizioni IP.",
        ),
    ),
    "EXPOSURE.PORTS.SKIPPED_UNVERIFIED": CatalogEntry(
        "Controllo porte non eseguito: dominio non verificato",
        I,
        F,
        "Per motivi legali ed etici il controllo dei servizi esposti viene eseguito solo dopo "
        "la verifica della proprietà del dominio.",
        ("Verificare il dominio pubblicando il record TXT indicato nella sezione Domini.",),
    ),
    "EXPOSURE.PORT.FTP": CatalogEntry(
        "Servizio FTP esposto su Internet (porta 21)",
        H,
        AC,
        "FTP trasmette password e file in chiaro: credenziali e documenti aziendali possono "
        "essere intercettati o rubati.",
        (
            "Disattivare FTP se non indispensabile.",
            "Sostituirlo con SFTP/FTPS o una piattaforma di file sharing sicura.",
            "Limitare l'accesso agli IP autorizzati tramite firewall.",
        ),
    ),
    "EXPOSURE.PORT.SSH": CatalogEntry(
        "Servizio SSH esposto su Internet (porta 22)",
        M,
        AC,
        "L'accesso amministrativo remoto è raggiungibile da chiunque ed è bersaglio costante "
        "di tentativi automatici di accesso.",
        (
            "Consentire SSH solo da IP autorizzati o tramite VPN.",
            "Disabilitare l'accesso con password e usare chiavi; disabilitare il login di root.",
        ),
    ),
    "EXPOSURE.PORT.TELNET": CatalogEntry(
        "Servizio Telnet esposto su Internet (porta 23)",
        C,
        AC,
        "Telnet è un protocollo di amministrazione senza cifratura: chiunque può intercettare "
        "le credenziali e prendere il controllo del dispositivo.",
        (
            "Disattivare immediatamente Telnet.",
            "Usare SSH raggiungibile solo via VPN.",
            "Verificare se il dispositivo (router, stampante, IoT) necessita aggiornamenti.",
        ),
    ),
    "EXPOSURE.PORT.SMTP": CatalogEntry(
        "Servizio SMTP esposto (porta 25)",
        L,
        A,
        "È normale per un server di posta, ma se non lo è va verificato: un server SMTP mal "
        "configurato può essere usato per inviare spam a vostro nome.",
        (
            "Confermare che l'host sia un server di posta autorizzato.",
            "Verificare che non sia un open relay e che sia aggiornato.",
        ),
    ),
    "EXPOSURE.PORT.SMB": CatalogEntry(
        "Condivisione file SMB esposta su Internet (porta 445)",
        C,
        AC,
        "Le cartelle condivise Windows raggiungibili da Internet sono il vettore classico dei "
        "ransomware (es. WannaCry): rischio di blocco totale dell'operatività.",
        (
            "Bloccare subito la porta 445 sul firewall perimetrale.",
            "Rendere accessibili le condivisioni solo da rete interna o VPN.",
            "Verificare l'assenza di compromissioni e l'aggiornamento dei sistemi.",
        ),
    ),
    "EXPOSURE.PORT.RDP": CatalogEntry(
        "Desktop remoto (RDP) esposto su Internet (porta 3389)",
        C,
        AC,
        "L'accesso remoto ai PC/server è aperto a tutto Internet: è la principale porta di "
        "ingresso dei ransomware nelle PMI.",
        (
            "Chiudere la porta 3389 verso Internet.",
            "Pubblicare l'accesso remoto solo tramite VPN o gateway con MFA.",
            "Controllare i log di accesso per tentativi riusciti sospetti.",
        ),
    ),
    "EXPOSURE.PORT.POSTGRES": CatalogEntry(
        "Database PostgreSQL esposto su Internet (porta 5432)",
        H,
        AC,
        "Il database con i dati aziendali è raggiungibile da Internet: un furto di credenziali "
        "o una vulnerabilità porterebbero a un data breach con obbligo di notifica.",
        (
            "Limitare l'accesso al database alla sola rete interna o agli IP applicativi.",
            "Verificare password robuste e cifratura delle connessioni.",
        ),
    ),
    "EXPOSURE.PORT.REDIS": CatalogEntry(
        "Redis esposto su Internet (porta 6379)",
        C,
        AC,
        "Redis spesso non richiede password: chiunque può leggere o modificare i dati e, in "
        "molti casi, prendere il controllo del server.",
        (
            "Bloccare la porta 6379 dall'esterno.",
            "Abilitare autenticazione (ACL) e bind solo su interfacce interne.",
        ),
    ),
    "EXPOSURE.PORT.MONGODB": CatalogEntry(
        "MongoDB esposto su Internet (porta 27017)",
        C,
        AC,
        "Database MongoDB esposti sono regolarmente svuotati e tenuti in ostaggio a scopo di "
        "estorsione.",
        (
            "Bloccare la porta 27017 dall'esterno.",
            "Abilitare l'autenticazione e il bind su interfacce interne.",
        ),
    ),
    # ---------------------------------------------------------------- Engine
    "SCAN.PLUGIN.INCOMPLETE": CatalogEntry(
        "Controllo non completato",
        I,
        F,
        "Uno dei controlli non è stato completato (timeout o servizio non raggiungibile): "
        "i risultati di quell'area potrebbero essere parziali.",
        ("Ripetere la scansione; se il problema persiste contattare il supporto.",),
    ),
}

_UNKNOWN = CatalogEntry(
    "Controllo non catalogato",
    I,
    F,
    "Risultato tecnico non ancora mappato nel catalogo NIS2.",
    ("Contattare il supporto per l'analisi del risultato.",),
)


def get_entry(check_id: str) -> CatalogEntry:
    entry = CATALOG.get(check_id)
    if entry is None:
        logger.error("check_id %s missing from NIS2 catalog", check_id)
        return _UNKNOWN
    return entry


def materialize(draft: FindingDraft) -> MaterializedFinding:
    entry = get_entry(draft.check_id)
    return MaterializedFinding(
        plugin=draft.plugin,
        check_id=draft.check_id,
        title=entry.title,
        severity=entry.severity,
        nis2_article=entry.article,
        nis2_article_title=entry.article_title,
        business_impact=entry.business_impact,
        remediation_steps=list(entry.remediation_steps),
        evidence=dict(draft.evidence),
        asset=draft.asset,
    )
