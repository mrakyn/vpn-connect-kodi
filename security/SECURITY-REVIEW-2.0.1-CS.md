# VPN Connect 2.0.1 – dílčí bezpečnostní revize
21.12.2026 | soukromý testovací kandidát, nikoli schválené vydání.

## Stav nálezů auditu 2.0.0
- SEC-01: očekávaný plán firewallu nahrazuje důvěru ve skutečný stav. Kontrola zahrnuje obsah, pořadí pravidel, první hook a jeho duplicitu. Při zjištěné změně se znovu instaluje plán; pokud nelze ověřit, nedochází k úmyslnému odstranění funkčního tunelu. Ochrana se při chybě neodstraňuje. Nejde o ochranu před útočníkem s root oprávněním ani o atomickou transakci mezi tabulkami/IPv4/IPv6; interval monitorování a chyby systému mohou vytvořit okno úniku. Skutečný legacy netfilter ověřen v izolovaném CI namespace a ve VM; viz výsledky níže.
- SEC-02: povinný přesný CN serveru a TLS 1.2+, odmítnutí prefixového porovnání, slabších digestů a změn účelu certifikátu. Úspěšná spojení s NordVPN v režimu UDP/TCP ve VM; fyzické zařízení a negativní TLS testy proti skutečnému serveru zbývají.
- SEC-03: záměrně ponechány výjimky pro LAN (SSH, NAS) a VPN endpointy. LAN proxy, DoH a předpoklady důvěry v lokální síť jsou mimo garanci.
- SEC-04: čtení hesla a WG profilu kontroluje typ souboru, vlastníka, oprávnění a zakazuje konečný symlink. Privátní adresář nesmí být konečný symlink. Nejedná se o šifrování; přístup root i některé ostatní cesty a rodičovské adresáře zůstávají mimo ochranu.
- SEC-05: obnovování existujícího guardu před odstraněním starých tunelů. První bootstrap bez Always-on a úmyslné odpojení zůstávají nechráněné; pořadí startu guardu a ConnMan ověřeno ve VM; nepřetržitý záznam paketů při startu a test na ARM zbývají.
- SEC-06: nezávislé časové limity připojení 30 s, reconnect stavu 25 s a volitelný TCP liveness test v tunelu (1.1.1.1 a 9.9.9.9; každých 10 s; 3 neúspěchy). U prvního AUTH_FAILED po předchozím úspěchu jeden retry, jinak chyba. Ve VM naměřeno 98,4–105,5 s; cíl 60–90 s nebyl dosažen. Nepřetržitý provoz API může záviset na DNS a externích službách. Kontrola veřejné IP, logy a časové limity DNS/HTTPS vyžadují další revizi.
- SEC-07: soukromé GitHub repo, CI bez účtu NordVPN. Produkční builder blokuje toto vydání; podpisy a veřejné publikování nezavedeny.

## Výsledky a rozsah – aktualizace 21.12.2026

### Identifikace kandidáta a automatizované testy

- Testovaný commit: `eb60e24` (zkrácený identifikátor; větev `security/2.0.1`).
- Lokální offline test: 138 testů, 137 úspěšných, 1 přeskočený.
- GitHub Actions Offline tests #3: Success; 138 testů, vše OK, 1,594 s (výpis dodaný vlastníkem projektu).
- Integrační test `sudo unshare --net python3 security/netfilter_namespace_test.py`: PASS. Skutečné legacy iptables v odděleném síťovém namespace; instalace, detekce změny vlastního řetězce i předřazeného hooku, oprava a odstranění vlastních pravidel se zachováním cizího pravidla. Nejde o kompletní test přenosu paketů.
- SHA-256 původního instalačního ZIP: `79ea4b031ed6a5cd88b069a14beca7a6e9b875aac742be9b7033e97ce29b2b60`. Tato aktualizace mění pouze dokumentaci, nikoliv instalátor ani testovaný kód.
- Merge do soukromé větve main potvrdil vlastník projektu; nový merge commit nebyl nezávisle načten z GitHubu.

### Prostředí funkčních testů

Oracle VirtualBox, Generic.x86_64, LibreELEC 12.2.1 / Kodi 21.3, Python 3.11.13, kernel 6.16.12, OpenVPN 2.6.14, OpenSSL 3.5.4, WireGuard tools 1.0.20250521, iptables 1.8.10 (legacy), systemd 255.22, Ethernet přes NAT. Výsledky podle SSH výpisů dodaných vlastníkem projektu. Nejde o ověření ARM ani všech konfigurací sítě.

| Test 2.0.1 | Výsledek | Důkaz / omezení |
|---|---|---|
| WireGuard | PASS | Handshake, split default routes, veřejná IP služby VPN |
| OpenVPN UDP a TCP | PASS | Tunel a přístup k veřejné IP; failover u obou protokolů |
| Detekce změny firewallu | PASS | Oprava změněného pravidla za 10 s; stav error, ochrana aktivní a ověřená |
| Kill switch po změně firewallu | PASS | Tunel odstraněn, běžná výchozí trasa; HTTPS s připnutou IP timeout 10 s, DROP 10 paketů / 588 B |
| DNS s aktivním tunelem | PASS | UDP i TCP port 53: DNAT k DNS VPN; počitadla tunelového egressu rostou |
| DNS bez tunelu | PASS | Kodi zastaveno, guard aktivní; všech 6 UDP/TCP pokusů selhalo, DROP 3 UDP a 12 TCP paketů, HTTPS timeout, LAN gateway ping 3/3 |
| Always-on, reboot (OpenVPN TCP) | PASS | Guard dokončil start před ConnMan; automatické připojení, ověřená ochrana |
| IPv6 | ČÁSTEČNĚ | IPv6 DROP instalován; funkční IPv6 ve VM nebylo k dispozici ani bez VPN |
| WireGuard reboot v 2.0.1 | NEOVĚŘENO | Test rebootu WireGuard proběhl ve verzi 2.0.0, nikoliv doloženě v tomto kandidátu |
| Wi-Fi, ARM, nezávislý packet capture | NEOVĚŘENO | Nutné doplnit |

Detail DNS: při aktivním tunelu vzrostlo počitadlo UDP DNAT z 1 na 9 a egress k VPN DNS z 1 na 9, TCP DNAT z 0 na 2 a TCP egress z 0 na 12. Přímé dotazy na veřejné DNS adresy byly přesměrovány; nápis původního DNS serveru v nslookup sám o sobě nedokazuje skutečný cíl paketu. Bez tunelu selhaly dotazy na oba veřejné resolvery i na VPN DNS (UDP EPERM, TCP timeout).

Detail bootu: start guardu 2,471891 s, dokončení 3,238691 s v monotónním journalu. Stav active v 3,237752 s, start ConnMan v 3,239671 s (guard o 1,919 ms dříve); explicitní Requires/After závislost. Není to důkaz absence úniku od zapnutí zařízení. Test s vypnutým Kodi potvrdil, že guard zůstal aktivní i bez tunelu.

### Failover – naměřené časy do úspěšného veřejného IPv4 probe

| Protokol | 2.0.0 | 2.0.1 | Zkrácení času |
|---|---:|---:|---:|
| WireGuard | 337 s | 103,6 s | 69,3 % |
| OpenVPN UDP | 217 s | 98,4 s | 54,7 % |
| OpenVPN TCP | 217 s | 105,5 s | 51,4 % |
| Průměr tří měření | 257 s | 102,5 s | 60,1 % |

Výpadky simulovány blokací původního endpointu. Ve všech třech případech kandidát připojil jiný server; během vzorkovaných HTTPS pokusů nebyla pozorována nezabezpečená veřejná IP. U WireGuard prvotní retry v 38,1 s, stav connected nového serveru v 84,5 s, úspěšný HTTPS až v 103,6 s. Stav connected proto nelze zaměňovat za potvrzenou dostupnost internetu. Problém TLS u jedné služby zjišťující veřejnou IP vyřešen použitím dostupné alternativy s připnutou IP před testem. Odlišné intervaly a probe služby, jediný běh na protokol: výsledky jsou orientační, nikoliv řízený benchmark. Cíl 60–90 s nesplněn; časové limity zatím ponechány kvůli stabilitě.

### Zbytková rizika a podmínky vydání

- Ochrana byla pozorována v konkrétních testech, nikoli kontinuálním zachytáváním paketů. Interval kontroly firewallu, neatomické změny a privilegovaný útočník zůstávají mimo garanci.
- DNS port 53 a omezení portu 853 nejsou plošnou blokací DoH. Výjimky pro LAN a VPN endpointy zůstávají; lokální root má přístup k nešifrovaným tajným údajům. Ochrana přesměrovaného či kontejnerového provozu není tímto testem doložena.
- 2.0.0 dříve funkčně ověřena na RPi4 LibreELEC 11.0.6/Kodi 20.3 a v uvedené VM. Kandidát 2.0.1 dosud neověřen na fyzických Pi 3/4/5. Otestovat aktuální LibreELEC, Ethernet, Wi-Fi, přechody protokolů, guard při rebootu WireGuard a UDP, zapnutí/vypnutí Always-on a obnovu sítě.
- Doplňte IPv6 test v prostředí s prokazatelně funkční IPv6 bez ochrany a nezávislý záchyt provozu na uplinku při startu, výpadku, failoveru a změnách firewallu. Ověřit bezpečné chování při souběhu s Docker a jinými pravidly, kde je relevantní.
- Před vydáním provést další revizi kontroly veřejné IP, logů, DNS/HTTPS, zbylých auditních nálezů a aktuálních bezpečnostních oznámení pro systémové komponenty. Tato aktualizace nezahrnuje nové CVE vyhledávání ani penetrační test.
- Ověřit integritu vydání, přístupová oprávnění a navrhnout podepisování a kontrolovaný distribuční proces. Produkční builder zůstává blokovaný.

**Rozhodnutí: soukromý testovací kandidát.** Úspěšné testy podporují pokračování ve validaci, nikoliv veřejnou distribuci či automatické aktualizace. Dokud nejsou zbylá rizika vyřešena nebo výslovně akceptována, nepublikovat.
