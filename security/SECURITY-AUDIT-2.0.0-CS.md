# VPN Connect 2.0.0 – bezpečnostní audit (předběžný)
Datum: 21. 12. 2026 | Auditor: Holly | Rozhodnutí: **NO GO pro veřejnou distribuci**, dokud nejsou zpracovány vysoké nálezy a ověřena ochrana na cílovém zařízení.

## Rozsah a metoda
Audit instalačního archivu service.nordvpn.connect-2.0.0.zip, SHA-256:
`928abecd03295f928e7aa7f2df63fb6b561d9632d3881ff3863ccef0dbf4b4f6`.
Kontrola síťových, konfiguračních, procesních, úložných, boot a distribučních rozhraní;
statická prohlídka a offline cílené simulace; přezkum aktuálních upstream advisories.
Nepřipojovali jsme se k RPi, účtu NordVPN, Cloudflare ani domácí síti. Žádné skutečné pakety/netfilter změny, externí penetrační test, kompletní SBOM ani komerční certifikace. Nebyly dostupné nástroje Bandit, Semgrep, pip-audit; nepředstíráme jejich výsledek. Zranitelnosti systému posuzujeme podle uživatelem uvedených verzí bez znalosti backportů distributora.

| Stav | Výsledek |
|---|---|
| Původní automatické testy | 127 prošlo, 1 přeskočen, 0 neúspěšných |
| Cílené kontrolní případy | 20 pozitivních kontrol; 3 potvrzené problematické scénáře, 1 doložená vlastnost návrhu |
| Fyzický test | Dřívější úspěšný výpadek tunelu a failover WG/UDP; tento audit na zařízení neproběhl |
| Bezpečnostní stav | Neprokázána odolnost proti všem únikům, zvláště změny pravidel, start, změny sítě a další kontejnery |

## Nálezy (priorita, nikoli formální CVSS)
### SEC-01 – vysoká: Kill Switch a důvěryhodnost kontroly pravidel
- resources/lib/protection.py, Firewall.install/verify: po instalaci uloží pravidla vrácená z kernelu jako referenci; neporovná jejich obsah s požadovaným plánem. Offline simulace, kde se OUT řetězec změnil na RETURN před vytvořením snímku, vrátila verify=True.
- service.py, Service.tick: při detekci změny po periodické kontrole (~10 s) zavolá fail(), čímž zastaví VPN. Neobnoví nezávislou blokaci. Simulace potvrdila, že se guard.arm nevolá. Pokud je IPv4 blokace odstraněna nebo překryta, může se otevřít přímý provoz; skutečný únik paketů zde nebyl měřen.
- Oprava: vytvořit kanonický očekávaný plán, kontrolovat všechny povinné hooky i přesný význam pravidel, při chybě nejprve obnovit blokaci a ověřit ji, teprve poté vypnout tunel; izolovaný test změny firewallu, Docker restartu, souběhu a dílčího selhání. Nelze chránit proti jinému úmyslně škodlivému root procesu; neslibovat absolutní ochranu.
- Pozn.: při prvním selhání arm() se v ne-Always-on režimu může uvolnit částečná blokace (connect/connect_wireguard); definovat explicitní fail-closed politiku od okamžiku aktivace.

### SEC-02 – střední až vysoká: validace identity a TLS politiky OpenVPN
- resources/lib/profile.py prepare(): vyžaduje CA, remote-cert-tls server a tls-auth/tls-crypt, ale verify-x509-name je nepovinné; jeho režim/počet argumentů není striktně kontrolován. Parser rovněž přijme tls-version-min 1.0; minimální TLS není explicitně vynuceno. Simulací potvrzeny chybějící ověření jména a přijetí nižšího minima (nikoli skutečné navázání slabého TLS).
- Dopad podmíněný původem konfigurace a chováním TLS/OpenVPN: oslabené připoutání k vybranému serveru, případné přijetí nevyhovujícího TLS. HTTPS CDN a CA jsou další bezpečnostní vrstvy; nejedná se o důkaz MITM či odcizení hesla.
- Oprava: po ověření reálných Nord profilů vyžadovat přesnou serverovou identitu, explicitní TLS >=1.2, validovat parametry a odmítnout nebezpečné či neznámé režimy. Test autentizace se špatným certifikátem.

### SEC-03 – vysoká v nedůvěryhodné síti: LAN výjimky a omezená izolace
- resources/lib/protection.py plans/local_networks: propouští provoz do přímo připojených RFC1918/link-local sítí včetně lokálních služeb a Docker bridge. Povolí jakýkoli hostitelský proces na IP/port VPN endpointu; přímý LAN proxy může přenášet provoz mimo VPN.
- Záměrná kompatibilita se SSH, NAS a discovery; není to důkaz úniku na běžném WAN. Na nepřátelské síti riziko TunnelCrack/LocalNet; navrhnout volitelný striktní režim s explicitními LAN výjimkami a upozorněním pro SSH obnovu. Žádný předpoklad eth0; ověřovat wlan0 i přepnutí sítě.
- DNS ochrana přesměrovává port 53 a omezuje 853; obecný HTTPS DoH nerozpoznává. Při funkčním Kill Switch má běžný veřejný HTTPS jít tunelem; DNS-only nemůže tvrdit úplnou ochranu DoH.

### SEC-04 – střední: root / citlivé údaje / lokální důvěra
- resources/lib/storage.py, controller.py, wireguard.py: složka 0700 a atomické soubory 0600; hesla a WG private key nejsou šifrovány. Test režimů prošel. OpenVPN přihlašovací soubor je dočasný v privátní složce, po normálním ukončení mazán. Jiný root doplněk, přístup k SD kartě či nešifrovaná záloha může data přečíst. Nedůvěryhodné další Kodi doplňky nejsou oddělené sandboxem. Privátní složky a podřízené soubory nejsou důsledně ověřované proti symlinkům; zkontrolovat vlastnictví, O_NOFOLLOW tam, kde to dává smysl.
- Nepublikovat osobní konfigurační soubory; dokumentovat lokální uložené klíče, postup jejich rotace, zálohování a odvolání. Nenabízet falešné „šifrování“ s klíčem uloženým vedle tajemství.

### SEC-05 – střední: běžný Kill Switch nechrání před spuštěním a po řádném ukončení
- ve výchozím stavu ochrany vypnuté; první doporučení serverů/DNS/CDN probíhá před arm(). Po běžném stop() se pravidla uvolní; v Always-on zůstávají. Always-on je experimentální, síť může být zablokována při chybné konfiguraci. Časový checkpoint je jen lokální odhad, ne důvěryhodný zdroj UTC.
- Oprava: zřetelně oddělit bootstrap, aktivní chráněnou relaci, deaktivaci a boot guard. Nezaručovat ochranu všech boot fází; otestovat boot a pád, včetně IPv6, s lokální konzolí.

### SEC-06 – střední: dostupnost / externí požadavky
- resources/lib/nord.py a catalog.py: HTTPS s defaultní validací certifikátu, zakázané proxy, omezené redirecty a velikost odpovědi. Některé katalogy mají limit 24 MiB na stranu; čtení může být pomalé, časový limit socketu není celkový deadline. OpenVPN log může dlouhodobě růst. Řešit celkový deadline, omezení cache a rotaci logů, robustnost JSON.
- public IP check používá obecný HTTPS socket a může závodit se změnou tunelu; v aktivní relaci svázat měření s tunelem a nedovolit fallback. Ověřit, že veřejné IP kontroly a DNS nezačínají mimo ochranu s výjimkou explicitně povoleného bootstrapu.

### SEC-07 – vysoká pro veřejnou distribuci: dodavatelský řetězec
- Kodi add-on může mít root oprávnění. Převzetí účtu hostingu/repository umožňuje doručování škodlivých aktualizací. Chybí veřejný proces podpisu, kontroly vydání a bezpečnostního hlášení.
- Doporučený model GitHub immutable releases + 2FA/passkey, chráněný release proces, podepsaný manifest, SHA-256, samostatný statický Cloudflare Pages hostname. Kodi checksum je indikátor změny, ne podpis. Ochrana účtu i ověření podpisu mimo Kodi jsou nezbytné. Nezveřejňovat 2.0.0; revize 2.0.1 až po opravách a testech.

## Známé chyby systémové platformy – časově citlivé
| Komponenta | Zjištění | Doporučení |
|---|---|---|
| LibreELEC 11.0.6 / Kodi 20.3 | stará platforma; oficiální downloads nabízí 12.2 jako stable a 13 beta | zkouška novější stabilní verze na náhradní SD, ne aktualizace naslepo |
| OpenVPN 2.5.8 | 2.5 je upstream nepodporovaná od 7/2025; OVPNX CVE-2024-27459/24974/27903 specifické primárně pro Windows, nikoli automaticky pro RPi | podporovaná větev z distribučního obrazu; nezapočítávat Windows jako potvrzený Linux exploit |
| OpenSSL 3.0.12 | CVE-2024-6119: možnost pádu při jmenné kontrole certifikátu, opraveno 3.0.15; 3.0 EOL 7.9.2026 dle upstream. | novější podporovaná větev v OS, ověřit backporty |
| Python 3.11.2 | upstream 3.11.18 má bezpečnostní opravy včetně CVE-2026-115557 (nedůvěryhodné intermediate CA), 3.11 je stále security-only do 10/2027 | aktuální bezpečnostní verze v OS, ověřit trust store; samotný kód doplňku neopravuje runtime |
| Kernel 6.1.74 / WG tools 20210914 | kernel a nástroje staré; seznam skutečných patchů a CVE pro image nebyl k dispozici | verzi kernelu a vendor patchset ověřit samostatně, aktualizovat celý obraz |
| Python závislosti | add-on nepřibaluje PyPI runtime knihovny, používá stdlib/Kodi a systémové nástroje | SCA samotného Pythonu nestačí, inventář celého OS |

Zdroje (ověřeno při auditu):
- https://community.openvpn.net/Pages/Supported%20versions
- https://openvpn.net/security-advisories/ (TunnelCrack, OVPNX)
- https://openssl-library.org/news/vulnerabilities-3.0/ (CVE-2024-6119)
- https://mirror.openssl-library.org/post/2026-09-16-eol30/
- https://www.python.org/downloads/release/python-31118/
- https://libreelec.tv/downloads/LE13/
- https://kodi.wiki/view/Add-on_repositories
- https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases

## Release gate 2.0.1
1. Opravit SEC-01/02; zohlednit další nálezy; testy všech změn.
2. Ověřit metadata ZIP, žádné tajné údaje, zdrojový kód/fix review; zopakovat statický audit a všechny testy.
3. Na testovacím RPi / oddělené LAN: UDP/TCP/WG; ethernet i Wi-Fi; normální a striktní LAN; měřit pakety na fyzickém rozhraní při odpojení/pádu tunelu, endpoint failover, změně pravidel, restartu Kodi/Docker, bootu a IPv6.
4. Zaznamenat povolené výjimky (VPN endpoint, DHCP, explicitní LAN) a ověřit, že ostatní veřejný provoz neodejde. Ověřit DNS port 53/853, DoH podle režimu, a lokální obnovu bez globálního flush firewallu.
5. Ověřit aktualizaci Kodi add-onu včetně Always-on boot kopie: nejprve vypnout Always-on, odpojit, nainstalovat, restart, ověřit, případně obnovit Always-on. Ověřit read-only recovery postup.
6. Zveřejnit opravené vydání se SHA-256 a podepsaným manifestem, s jasnou maticí podporovaných OS. Neoznačovat za certifikovaně bezpečné.

## Protokol cílených kontrol
SHA256: 928abecd03295f928e7aa7f2df63fb6b561d9632d3881ff3863ccef0dbf4b4f6
PASS archive paths, duplicate names, symlinks, sensitive filenames
PASS OVPN rejects up
PASS OVPN rejects plugin
PASS OVPN rejects script-security
PASS OVPN rejects config
PASS OVPN rejects management
PASS OVPN rejects compress
PASS OVPN rejects ca
PASS WG rejects PostUp
PASS WG rejects PreDown
PASS WG rejects SaveConfig
PASS WG rejects nonfull tunnel
PASS WG rejects local endpoint
PASS hostname path traversal
PASS credential newline
PASS redirect http://api.nordvpn.com/x
PASS redirect https://example.invalid/x
PASS redirect https://api.nordvpn.com:444/x
PASS private directory and file mode
PASS default DROP in expected IPv4/IPv6 rules
FINDING unrestricted attached private LAN and endpoint exceptions (design)
FINDING SEC-01: installed rules differ from plan yet verify() returns True (simulated)
FINDING SEC-02: no mandatory exact server identity; low TLS minimum accepted by parser
FINDING SEC-01b: drift detection stops tunnel without restoring verified block (simulated)
Audit complete; no actual packet capture, remote access or firewall modification.
