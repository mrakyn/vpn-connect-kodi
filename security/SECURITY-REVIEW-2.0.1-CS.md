# VPN Connect 2.0.1 – dílčí bezpečnostní revize
21.12.2026 | soukromý testovací kandidát, nikoli schválené vydání.

## Stav nálezů auditu 2.0.0
- SEC-01: očekávaný plán firewallu nahrazuje důvěru ve skutečný stav. Kontrola zahrnuje obsah, pořadí pravidel, první hook a jeho duplicitu. Při zjištěné změně se znovu instaluje plán; pokud nelze ověřit, nedochází k úmyslnému odstranění funkčního tunelu. Ochrana se při chybě neodstraňuje. Nejde o ochranu před útočníkem s root oprávněním ani o atomickou transakci mezi tabulkami/IPv4/IPv6; interval monitorování a chyby systému mohou vytvořit okno úniku. Skutečný netfilter zatím neověřen.
- SEC-02: povinný přesný CN serveru a TLS 1.2+, odmítnutí prefixového porovnání, slabších digestů a změn účelu certifikátu. Ověřit s NordVPN na reálném zařízení.
- SEC-03: záměrně ponechány výjimky pro LAN (SSH, NAS) a VPN endpointy. LAN proxy, DoH a předpoklady důvěry v lokální síť jsou mimo garanci.
- SEC-04: čtení hesla a WG profilu kontroluje typ souboru, vlastníka, oprávnění a zakazuje konečný symlink. Privátní adresář nesmí být konečný symlink. Nejedná se o šifrování; přístup root i některé ostatní cesty a rodičovské adresáře zůstávají mimo ochranu.
- SEC-05: obnovování existujícího guardu před odstraněním starých tunelů. První bootstrap bez Always-on a úmyslné odpojení zůstávají nechráněné; startup race, restart Kodi a kernel musí být otestovány.
- SEC-06: nezávislé časové limity připojení 30 s, reconnect stavu 25 s a volitelný TCP liveness test v tunelu (1.1.1.1 a 9.9.9.9; každých 10 s; 3 neúspěchy). U prvního AUTH_FAILED po předchozím úspěchu jeden retry, jinak chyba. Cíl 60–90 s není ověřený. Nepřetržitý provoz API může záviset na DNS a externích službách. Kontrola veřejné IP, logy a časové limity DNS/HTTPS vyžadují další revizi.
- SEC-07: soukromé GitHub repo, CI bez účtu NordVPN. Produkční builder blokuje toto vydání; podpisy a veřejné publikování nezavedeny.

## Výsledky a rozsah
138 unit testů, 137 úspěšných a 1 přeskočený. Simulace, nikoliv skutečný packet capture. Nový test v samostatném síťovém namespace je připraven pro GitHub Actions (legacy iptables). Musí se spustit v CI; v tomto prostředí nejsou iptables.
2.0.0 funkčně ověřeno uživatelem: RPi4 LibreELEC 11.0.6/Kodi 20.3, VM Generic x86_64 LibreELEC 12.2.1/Kodi 21.3 (UDP/TCP/WG, reconnect a failover, DNS, Always-on, graf a jazyky). IPv6 ve VM nebylo dostupné ani bez VPN. Pi3/4/5 pro LibreELEC 12.2.1 zatím neověřeny.

## Podmínka vydání
Retest 2.0.1 nejdřív ve VM: všechna tři spojení, kill switch, výpadek endpointu a failover, DNS/IPv6, Always-on včetně reboot a vypnutí, kontrola skutečného netfilteru, packet capture na uplinku z vnějšího prostředí; poté aktuální LibreELEC na fyzických Pi 3/4/5, Ethernet a Wi-Fi. Ověřit aktuální bezpečnostní aktualizace systémového OpenVPN/OpenSSL, kernelu a dalších komponent. Dokud nejsou zbylá rizika vyřešena nebo výslovně akceptována, nepublikovat.
