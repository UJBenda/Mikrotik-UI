# MikroTik Controller – návrh architektury

Stav k 2026-10-18. Živá verze dokumentu je v Claude Docs; tento soubor je verzovaná kopie u kódu.

## Cíl a přijatá rozhodnutí

Stavíme vlastní webový controller pro MikroTik ve stylu UniFi: víc firem (tenantů), každá s mnoha lokalitami, lokalita klidně se 40 zařízeními (routery, switche, AP, PtP spoje). Cílem je centrální správa, topologická mapa, sledování klientů, VLAN a provozu, statistiky a hlídání chyb.

| Oblast | Rozhodnutí |
| --- | --- |
| Konektivita | Výhradně odchozí spojení ze zařízení na TCP 443 |
| Hlavní kanál | SSTP tunel (skutečné TLS), jeden tunel na každé zařízení |
| Záložní kanál | HTTPS check-in přes `/tool fetch` ze scheduleru |
| Koncentrátor | Fyzický MikroTik; v kódu abstrakce pro pozdější accel-ppp + RADIUS na Linuxu |
| Běh controlleru | Nativně na Debianu, bez Dockeru (systemd, PostgreSQL, nginx) |
| Jazyk | Python (FastAPI, SQLAlchemy/Alembic) |
| Změny konfigurace | Desired state + automatický rollback |
| Dva režimy (pros. 2026) | **Sledovaná** zařízení se jen čtou; **řízená** se staví z čisté konfigurace (viz „Sledované a řízené“) |
| RouterOS | Pouze v7 (REST API); v6 nepodporujeme |
| Měřítko | Stovky zařízení, s rezervou na víc |
| Web UI | Jen pro administrátory, dostupné z VPN / admin sítě |
| CA | Vlastní CA pro klientské certifikáty, generovaná na serveru, root uložený offline |
| Retence | Měsíce (metriky, IPFIX, audit) kvůli dohledání incidentů |
| Redundance | Druhý koncentrátor se připraví v návrhu od začátku |

## Architektura

Controller je sada systemd služeb na jednom Debianu; koncentrátor je samostatný fyzický MikroTik v DMZ s vlastní veřejnou IP a hostname. Zařízení v terénu nemají otevřený žádný port.

```
Zařízení v terénu                       Koncentrátor (DMZ)            Controller (Debian)
┌──────────────────────┐  SSTP 443     ┌────────────────────┐  API  ┌──────────────────────┐
│ Firma A · lokalita 1 │──────────────►│ MikroTik SSTP      │◄──────│ nginx · TLS          │
│ Firma A · lokalita 2 │               │ tunel↔tunel drop   │       │ mtc-web · UI + API   │
│ Firma B · lokalita 1 │               └────────────────────┘       │ mtc-worker           │
│ (žádný otevřený port)│──────── HTTPS check-in 443 (záložní) ─────►│ mtc-collector        │
└──────────────────────┘                                            │ PostgreSQL+Timescale │
                                                                    └──────────┬───────────┘
                                                                               │ syslog, audit
                                                                        ┌──────▼──────┐
                                                                        │ Wazuh SIEM  │
                                                                        └─────────────┘
```

Zařízení otevírají jen odchozí spojení; správu začíná vždy controller a do tunelů vede jen přes koncentrátor.

| Balíček (.deb) | Služba | Obsah |
| --- | --- | --- |
| `mtc-core` | `mtc-web` | Web UI, REST API, tenanti, uživatelé, adopce, DB migrace |
| `mtc-worker` | `mtc-worker` | Polling, fronta změn, rollback, firmware rollout |
| `mtc-collector` | `mtc-collector` | IPFIX kolektor, příjem syslogu; lze přesunout na jiný stroj |
| `mtc-backup` | součást workeru | Příjem, šifrování a verzování záloh, diffy |
| moduly v aplikaci | — | VLAN, CAPsMAN, PtP, topologie; zapínají se per tenant |

Adresáře:

- `/opt/mtcontroller/` – aplikace + Python venv
- `/etc/mtcontroller/` – `config.toml`, certifikáty, master klíč (root:mtcontroller, 0640)
- `/var/lib/mtcontroller/` – zálohy, exporty, uploady z check-inů

Pravidla pro přenositelnost: konfigurace jen z `config.toml` / env, žádné natvrdo zadané hostitele, data jen ve vyjmenovaných adresářích. Služby běží pod uživatelem `mtcontroller`, ne jako root.

Tunelový pool (např. 10.200.0.0/16) je mimo všechny sítě zákazníků. Na controlleru je jedna statická routa na pool přes koncentrátor.

## Konektivita

Každé zařízení si samo otevře dvě odchozí spojení na 443 a obě musí být skutečné TLS, aby prošla i přes DPI.

1. **SSTP tunel** (`/interface sstp-client`) na hostname koncentrátoru. Platný certifikát a `verify-server-certificate=yes`. Přes tunel controller mluví s REST/API-SSL/SSH zařízení.
2. **HTTPS check-in** (scheduler + `/tool fetch`) na `https://<checkin-host>/api/checkin` každé 1–5 min. Posílá heartbeat a stav tunelu, stahuje frontu příkazů, nahrává zálohy. Funguje i bez tunelu, takže přes něj jde tunel opravit.
   Skript posílá svou verzi (`sv`, `routeros.CHECKIN_REV`); starší controller jednou přeinstaluje
   (příkaz `checkin_update`). Když fetch selže, skript znovu dosadí CA controlleru – stáhne ji
   přes HTTP a ponechá jen se shodným otiskem, nastaví `trusted=yes` (smazaná / nedůvěryhodná CA
   by jinak check-in zastavila natrvalo). Zařízení, které už CA nemá a staré skripty tu opravu
   neumí: `mtc-admin device-trust` vypíše příkaz pro jeho terminál; `mtc-admin doctor` hlásí,
   když nginx předkládá zařízením certifikát mimo CA controlleru.

Jeden tunel na každé zařízení, ne jen na gateway lokality. Důvod: zákazníci mají překrývající se LAN (192.168.88.0/24 všude) a s vlastní tunelovou IP má každé zařízení unikátní management adresu bez NATu a bez sahání do LAN zákazníka.

Adresní plán poolu: `10.200.0.0/16` rozdělený na /24 bloky přidělované tenantům (254 zařízení na blok, tenant může mít víc bloků). Bloky jsou jen pro přehlednost, izolaci vynucuje firewall. Pro stovky až tisíce zařízení pool stačí; v případě potřeby lze přidat další /16.

Omezení: SSTP je TCP-over-TCP, propustnost je nižší. Pro správu, polling a zálohy to stačí; IPFIX z velkých gatewayí může tunel vytížit (viz Sběr dat). Při stovkách tunelů je potřeba koncentrátor s dostatečným CPU na TLS (RB5009 / CCR2004 a výš).

Redundance: SSTP klient míří na hostname, ne IP. Druhý koncentrátor se stejnou konfigurací PPP secretů (synchronizuje controller) a skript na zařízení, který při výpadku přepne `connect-to` na záložní hostname.

## Bezpečnost

Princip: zařízení se nevidí navzájem, zařízení nevidí controller jinak než přes dvě definované služby a controller je jediné místo, odkud jde zařízení spravovat. Kompromitace jednoho zařízení nebo jednoho tenanta nesmí otevřít cestu dál.

### Koncentrátor (vrstva 1)

- PPP profil: `interface-list=TUNNELS`, `only-one=yes`, `change-tcp-mss=yes`, žádný bridge, /32 point-to-point.
- Forward: povolit jen `src=<controller>` → pool na portech 443 (REST), 8729 (API-SSL), 22 (SSH), 8291 (Winbox); established/related; všechno ostatní z `TUNNELS` drop, včetně tunel↔tunel a tunel→internet.
- Input z `TUNNELS`: drop (koncentrátor se z tunelů nedá spravovat).
- Autentizace: unikátní jméno + dlouhé náhodné heslo per zařízení **a** klientský certifikát z vlastní CA controlleru. Odebrání zařízení = zakázání secretu + revokace certifikátu (CRL).
- Správa koncentrátoru jen z management sítě controlleru, ne z internetu. Rate-limit nových TLS spojení na 443 proti brute-force a DoS.

### Zařízení (vrstva 2)

- `/ip service`: www-ssl, api-ssl, ssh, winbox s `address=<controller>/32`; telnet, ftp, www, api (plaintext) vypnuté.
- Input firewall: management povolený jen ze SSTP rozhraní a jen od IP controlleru; zbytek podle role zařízení.
- Uživatelé: servisní účet controlleru se skupinou s minimálními právy, lokální admin účet zákazníka zůstává, ale je auditovaný.
- Vypnout MAC-server / MAC-Winbox a neighbor discovery na klientských a WAN portech; zapnuté jen na infrastrukturních.
- `/ip ssh strong-crypto=yes`, `/tool bandwidth-server` vypnout, `/ip proxy`, `/ip socks`, `/ip upnp` vypnuté, pokud nejsou potřeba.
- Tyto položky jsou **baseline profil**, který controller pravidelně kontroluje a odchylky hlásí.

### Controller host (vrstva 3)

- Debian minimal, `unattended-upgrades`, nftables default drop. Z internetu jen 443 pro check-in přes nginx; web UI a SSH jen z admin sítě / VPN.
- Postgres poslouchá jen na localhost / unix socketu; služby pod vlastním uživatelem, systemd sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, `CapabilityBoundingSet=`).
- Web UI a check-in API na **různých hostname** a v nginx na různých `server` blocích; UI má `allow <admin síť>; deny all;`.

### Aplikace a víc firem (vrstva 4)

- Hierarchie tenant → lokalita → zařízení. Každý dotaz filtruje `tenant_id` v aplikaci a Postgres **row-level security** to vynucuje podruhé (`SET app.tenant_id` per transakce, aplikace se připojuje rolí bez `BYPASSRLS`).
- Role: superadmin (provozovatel), tenant-admin, technik, read-only; práva lze omezit na lokality.
- Povinné MFA (TOTP nebo WebAuthn) pro všechny přihlašovací účty; session cookies `Secure`, `HttpOnly`, `SameSite=Strict`; CSRF ochrana.
- Check-in API: každé zařízení má vlastní token (v DB jen hash), požadavek podepsaný HMAC s časovou značkou proti replay; volitelně mTLS stejným klientským certifikátem jako SSTP.
- Příkazy z fronty smí obsahovat jen předem definované akce, ne libovolný skript z webu, pokud uživatel nemá výslovné právo.

### Tajemství

- Hesla zařízení, API tokeny a zálohy `show-sensitive` šifrované v DB/na disku (envelope encryption, master klíč mimo DB v `/etc/mtcontroller/`, později HSM/TPM nebo Vault).
- Pravidelná rotace hesel servisních účtů na zařízeních, řízená controllerem.
- Vlastní CA: root CA vygenerovaná na serveru, poté přesunutá offline (šifrovaný USB / trezor); na serveru zůstává jen intermediate CA, která podepisuje klientské certifikáty zařízení.

### Audit

- Každá akce (kdo, kdy, na čem, diff před/po) do neměnného audit logu v DB (append-only, trigger brání UPDATE/DELETE) a zároveň jako syslog do Wazuhu.
- Alerty: nové přihlášení do zařízení mimo controller, změna konfigurace mimo controller (drift), opakované selhání SSTP autentizace, neznámý klient na management VLAN.

## Adopce zařízení

Adopce je jeden řádek vložený do terminálu MikroTiku; zařízení pak čeká ve stavu „pending“, dokud ho technik v controlleru neschválí a nepřiřadí k lokalitě.

1. Technik v controlleru vygeneruje **jednorázový adopční token** pro tenanta/lokalitu (platnost např. 1 h, jedno použití).
2. Na zařízení: `/tool fetch url="https://<checkin-host>/adopt/<token>" dst-path=adopt.rsc; /import adopt.rsc`.
3. Bootstrap skript pošle identitu zařízení (sériové číslo, model, verze RouterOS, MAC) a dostane zpět jen dočasný check-in klíč.
4. Controller zobrazí zařízení jako pending; technik ověří sériové číslo a schválí.
5. Po schválení controller přes check-in doručí konfiguraci: klientský certifikát + klíč, SSTP klienta (hostname, uživatel, heslo, `verify-server-certificate=yes`), servisní účet API, omezení `/ip service`, input firewall pro management, scheduler check-inu. Na koncentrátoru založí `/ppp/secret` s pevnou IP.
6. Controller ověří, že tunel naběhl a API odpovídá; teprve pak smaže dočasný klíč a stav je „adopted“.

Bezpečnostní detaily: token se po použití zneplatní; bootstrap skript se stahuje přes ověřené HTTPS (`check-certificate=yes` s veřejným certifikátem check-in hostu); odpojení zařízení (unadopt) vše vrací a revokuje certifikát.

### Prázdné zařízení (smazaná konfigurace)

Adopční příkaz i příkaz výchozí konfigurace role začínají `net_bootstrap_body`: když zařízení
nemá žádnou IP ani DHCP klienta, založí `bridge` se všemi ethernety, DHCP klienta na bridgi
(komentář `mtc bootstrap`), počká na adresu (60 s, jinak `:error`) a zapne NTP (zařízení bez
RTC začíná v roce 1970 a ověření certifikátu controlleru by selhalo). Zařízení s IP nemění.
Příkaz se vkládá přes Winbox (MAC) nebo sériovou konzoli.

### Device-mode (RouterOS 7.13+)

Od 7.17 mají nové routery režim z výroby: advanced na CCR a řadě 1100, home na domácích routerech, basic na
ostatních. Home zakazuje `/tool fetch` i plánovač – bez nich adopce ani check-in nefungují – a zapnout je jde jen
s fyzickým potvrzením (tlačítko reset/mode nebo vypnutí napájení do 5 minut), vzdáleně ne.

- **Pojistka adopce** (`routeros.device_mode_guard`): příkaz adopce nejdřív zjistí, jestli smí fetch a scheduler.
  Hodnota, kterou uživatel nezměnil, může přijít prázdná – pak platí výchozí stav režimu (home = vypnuto). Když
  nesmí, skript skončí srozumitelnou hláškou s příkazem `/system/device-mode/update fetch=yes scheduler=yes`
  (povolí jen to potřebné, režim zůstane; dřív radil přepnout celé zařízení na advanced).
- **Inventura** čte `/system/device-mode` (sekce `device_mode`, pomalá). `hardening.device_mode` z ní spočítá
  režim, příznak flagged a stav funkcí, které controller používá (fetch, scheduler, bandwidth-test, sniffer).
- **Nálezy** v bezpečnostním auditu: `device_mode_flagged` (kritické → alert `security_exposed`: RouterOS při
  startu našel podezřelou konfiguraci, vypnul ji a omezil funkce – zařízení mohlo být napadené) a
  `device_mode_mgmt` (varování: device-mode zakazuje fetch nebo scheduler, controller nemůže posílat změny).
- Neověřeno na zařízení v režimu home – hlavně jestli REST vrací u nezměněných funkcí prázdnou hodnotu, nebo
  skutečný stav.

## Sběr dat

Worker (asyncio, omezený počet souběžných spojení) se ptá každého zařízení zvlášť přes REST API nad tunelem. Intervaly jsou odstupňované podle toho, jak rychle se data mění.

| Interval | Data | Zdroj v RouterOS |
| --- | --- | --- |
| 30–60 s | Čítače rozhraní, CPU/RAM, stav linků, wifi klienti (signál, rate, bytes) | `/interface`, `/system/resource`, `/interface/wifi/registration-table` |
| 5 min | Sousedé, MAC tabulky, ARP, DHCP, STP, chyby portů, PoE, SFP | `/ip/neighbor`, `/interface/bridge/host`, `/ip/arp`, `/ip/dhcp-server/lease`, `/interface/bridge/port`, `/interface/ethernet` |
| Denně / při změně | Export, binární záloha, balíčky, RouterBOOT | `/export show-sensitive`, `/system/backup`, `/system/package`, `/system/routerboard` |

Uložení: **PostgreSQL + TimescaleDB** pro časové řady (retence v řádu měsíců, průběžné agregace hodinové/denní, komprese starších chunků), běžné tabulky pro stav a konfiguraci.

Provoz per klient: na gatewayích lokalit **traffic-flow (IPFIX)** posílaný tunelem na `mtc-collector`; agregace podle IP/MAC, VLAN a lokality. Kvůli kapacitě SSTP posílat jen z gatewayí a s vzorkováním, kde je provoz velký.

Syslog: ze všech zařízení na collector a odtud do Wazuhu (bezpečnostní události, přihlášení, změny).

## Korelace a topologie

Topologie lokality se skládá ze snapshotu všech jejích zařízení ve stejném časovém okně (5 min) a výsledkem je graf: zařízení, porty, linky (drát / rádio) a na nich zavěšení klienti.

1. **Hrany** z `/ip/neighbor` (MNDP/LLDP): „A ether5 ↔ B sfp1“. Discovery zapnuté jen na infrastrukturních portech.
2. **Uplinky**: porty, na kterých je soused, se označí jako infrastrukturní.
3. **Drátoví klienti**: MAC z bridge host tabulek; poloha = port, kde je MAC vidět a který není uplink. MAC jen na uplinkách = za nespravovaným switchem → okrajový port s nejvíc MAC, v mapě jako „unmanaged switch“.
4. **Wifi klienti**: přesně z registration table (AP, rozhraní, SSID, signál); VLAN z datapathu nebo bridge host.
5. **Rádiové spoje**: registration table na obou koncích (MAC protistrany, signál, CCQ, rate) → hrana typu rádio s metrikou kvality.
6. **Identita klienta**: IP a hostname z DHCP leases a ARP gatewaye.
7. **Provoz**: wifi bytes z registration table; drát z čítačů portu, pokud je na portu jediný klient; jinak z IPFIX podle IP.
8. **STP**: root bridge z `/interface/bridge/monitor`, role a stav portů z `bridge/port`; alert na změnu rootu a časté přepínání portů. **Zdraví stromu** (`stp.health`): z monitoru bridge se čte počítadlo `topology-changes` a `last-topology-change`; při uložení inventury se z přírůstku skládají desetiminutové součty za 24 h (sekce `stp_health`, restart = počítadlo od nuly, mezera delší než hodina = jen nový základ). Při plné inventuře se navíc čte `/interface/bridge/port/monitor` (počítadla po portech – kterým portem změny přicházejí; chyba příkazu se nezapisuje). Mapa → STP ukazuje změny za hodinu/den a čas od poslední; od 6 změn za hodinu alert `stp_flapping` (od 60 kritický), jeden za lokalitu u brány – změnu vidí každý switch stromu. Switche SwOS: šablona čte `dot1dStpTopChanges` a `dot1dStpTimeSinceTopologyChange` (mez 300 s).
9. **Chyby portů**: delty čítačů (FCS, align, too-short, link-downs) za interval; alert na růst, ne na absolutní hodnotu.

Historie polohy klientů se ukládá jako intervaly (MAC, port, VLAN, od–do), takže jde zpětně dohledat „kde byl klient X ve 14:00“.

## Bezpečná změna konfigurace

Každá změna, která může odříznout zařízení (VLAN, bridge, firewall, wifi frekvence, adresace), jde přes automatický rollback; bez potvrzení se zařízení samo vrátí.

1. Controller vytvoří zálohu (export + `.backup`) a uloží ji.
2. Naplánuje na zařízení scheduler „za N minut (výchozí 5) obnov zálohu / spusť revert skript“.
3. Aplikuje změnu jako jeden `.rsc` skript.
4. Čeká, až se zařízení ozve přes tunel nebo check-in a projde kontrolou (API odpovídá, sousedé na místě).
5. Úspěch → zruší revert scheduler a zapíše změnu do auditu. Neúspěch → zařízení se samo vrátí, změna je označena jako selhaná.

Pravidla:

- Controller pracuje s **požadovaným stavem** (desired state) a sám spočítá diff vůči skutečnému stavu.
- Změny na víc zařízeních jdou **od nejvzdálenějšího** k nejbližšímu (podle topologie).
- Management VLAN a cesta k controlleru jsou chráněné: změnu, která by je přerušila, controller odmítne.
- Volitelně „dry run“: zobrazit vygenerovaný skript a diff bez aplikace.

### Implementace (commit-confirm, obdoba UniFi SafeOps)

Plán s `revert_script` (zatím modul `ports`) se aplikuje takto (`routeros.safe_apply_body`):

1. Na zařízení se uloží skript `mtc-revert` (návrat do stavu z inventury + nahlášení
   `status=reverted` + úklid) a `mtc-confirm-tick`, scheduler `mtc-confirm` ho spouští každou minutu.
2. Tik přičítá globální počítadlo; po `confirm_minutes` (výchozí 5) ticích spustí návrat.
   Nezávisí na tom, kdy RouterOS scheduler poprvé spustí, ani na půlnoci; po restartu se počítá znovu.
3. Provede se změna a pošle se ack → plán `confirming`, termín `confirm_deadline`.
4. Další check-in zařízení (cesta ke správě funguje) → controller pošle `confirm_plan`
   (smaže scheduler a skripty) → plán `applied`.
5. Když se zařízení neozve, po N minutách se samo vrátí a nahlásí `reverted` → plán
   `rolled_back`, alert `change_rolled_back`. Plán v `confirming` po termínu → alert `change_unconfirmed`.

**Návrat ze živého stavu** (`routeros.guard_revert`, od prosince 2026): pro každé `set` v návratu si zařízení těsně
před změnou uloží aktuální hodnotu vlastnosti i s typem (globální `mtcRvPre`) a hned po změně její textovou podobu
(`mtcRvPost`). Návrat vrací hodnotu z doby těsně před změnou; hodnotu z inventury jen když proměnná chybí (restart)
nebo ji zařízení odmítne. Vlastnost, která už nemá hodnotu nastavenou změnou, se nechá být a zapíše se do logu
(„zmenen rucne po zmene - ponechavam“): 16. 12. 2026 návrat přepsal ruční opravy správce udělané během okna pro
potvrzení. Každý příkaz návratu na nejvyšší úrovni běží ve vlastním `:do … on-error` (jeden chybný krok nezastaví
zbytek); řádky uvnitř bloků a řetězců zůstávají, jak jsou. `add`/`remove` se vracejí jako dřív. Zdroj návratu nad
48 kB se nehlídá (velikost skriptu na zařízení).

**Co zavřel audit z prosince 2026** (`tests/test_safeapply.py`; neověřeno na skutečném hardwaru):

- `reverted` změnu uzavře: příkaz i čekající potvrzení se ukončí. Změna s návratem se nikdy neposílá podruhé
  (`requeue_stale`) – bez odpovědi je po 10 minutách `failed`. Příkaz, který nejde sestavit, se označí jako `failed`
  a check-in nezastaví.
- Zařízení odmítne potvrzení, když už nemá časovač `mtc-confirm` (= vrátilo se nebo se právě vrací) → plán
  `rolled_back`. Odmítnutí až při opakovaném poslání = první potvrzení prošlo a ztratila se jen odpověď → `applied`.
- Hlášení o návratu, které neprojde, opakuje scheduler `mtc-reverted` každou minutu, nejvýš den. Když controller
  potvrzení zadržel a 10 minut po termínu nic nedorazí, i když se zařízení hlásí, plán se uzavře jako vrácený
  (`plan.revert_assumed`).
- **Vždy jen jedna změna** (`plans.in_flight`): dokud je změna odeslaná, čeká na potvrzení nebo selhala v půlce a teprve
  se vrátí, zařízení dostane jen potvrzení. Sladění spočítané dřív, než se projevilo jiné, se neodešle
  (`plans.outdated` → `superseded`) a musí se spočítat znovu.
- U `set` v návratu se vlastnost, podle které selektor hledá, vrací až poslední. Pravidla izolace se vracejí ve svém
  pořadí i s IPv6.

Ochrany: plán propadne, když se konfigurace portů od jeho vzniku změnila (`portcfg.config_basis`);
řádky bridge VLAN s více ID nebo rozsahem se neupravují; změna uplinku (root port STP, port ke
spravovanému zařízení) dostane varování. Změnu smí zadat technik, aplikovat (`apply`) jen správce.

## Moduly

### Firmware

- Kanály stable / long-term per tenant nebo lokalita; verze schvaluje admin.
- Postupný rollout: testovací zařízení → jedna lokalita → zbytek; automatická pauza, když se zařízení po upgradu neozve.
- Před upgradem záloha; po upgradu RouterOS upgrade RouterBOOT (`/system/routerboard/upgrade`) a druhý reboot.
- Kontrola balíčků: `wifi-qcom` / `wifi-qcom-ac` vs. `wireless` se nesmí omylem vyměnit.
- Okna údržby per lokalita.

### Zálohy

- Denně a před každou změnou: `/export show-sensitive` + `.backup` s heslem; zařízení je nahraje přes `/tool fetch upload=yes` na check-in endpoint.
- Verzování, textový diff exportů, detekce driftu (ruční změny mimo controller).
- Šifrování na disku; retence např. 30 denních + 12 měsíčních.
- Obnova z controlleru jedním klikem (přes rollback mechaniku).

### VLAN

- VLANy se definují na lokalitě (ID, jméno, účel: mgmt, zaměstnanci, hosté, kamery…).
- Porty mají roli trunk / access / hybrid; controller generuje `/interface/bridge/vlan`, `bridge/port` (pvid, frame-types, ingress-filtering) a zapne `vlan-filtering=yes`.
- Kontrola cesty: VLAN musí být povolená na všech uplinkách od AP/portu až ke gatewayi (z topologie).
- Management VLAN je chráněná a změny jdou vždy s rollbackem.
- **VLAN lokality na sledovaném switchi** (`vlanprep.status`): detail zařízení vrací `site_vlans` (které sítě
  lokality chybí, zda je zapnuté vlan-filtering) a UI ukáže poznámku. Plán, který je doplňoval („Připravit VLAN
  lokality“), byl v prosinci 2026 odstraněn – sledovaný switch se jen čte, řízený dostane sítě se sladěním.
- **Vestavěný profil „Trunk – všechny VLAN“**: v `port_profile` s `builtin=true`, PVID 1 netagovaně
  a `tagged='*'` = všechny sítě lokality zařízení kromě PVID; `*` se rozvine až při použití
  (`profiles.expand`), takže nová síť lokality se do profilu promítne sama. Založí se
  tenantovi při prvním výpisu profilů, nejde smazat (migrace 0022).

### WiFi CAPsMAN

- Na lokalitě jedno zařízení jako CAPsMAN manager, ostatní AP jako CAP; controller spravuje konfiguraci manageru (SSID, zabezpečení, datapath VLAN, kanály, provisioning). Wifi tak jede i bez spojení s controllerem.
- Podpora obou generací: nový `/interface/wifi` (wifi-qcom) a starý `/caps-man` (wireless); každá pod jiným managerem.
- Monitoring: klienti per AP a SSID, signál, roaming mezi AP, vytížení kanálů.

### WiFi PtP

- Monitoring obou konců: signál, noise, SNR, CCQ, TX/RX rate, latence a ztrátovost přes spoj, historie a trend.
- Alerty na pokles pod práh nebo proti dlouhodobému průměru.
- Změny (frekvence, šířka, protokol) vždy nejdřív na vzdáleném konci, pak na bližším, oba s rollbackem.

## Datový model

Všechny tabulky kromě globálních číselníků nesou `tenant_id` a jsou pod row-level security.

| Tabulka | Klíčové sloupce | Poznámka |
| --- | --- | --- |
| `tenant` | id, name, tunnel_block | Firma |
| `site` | id, tenant_id, name, address, maintenance_window | Lokalita |
| `device` | id, tenant_id, site_id, serial, model, ros_version, role, tunnel_ip, state | state: pending / adopted / offline / removed |
| `device_secret` | device_id, kind, ciphertext, rotated_at | Hesla, tokeny, certifikáty, šifrovaně |
| `interface` | id, device_id, name, type, mac, is_uplink | |
| `link` | id, site_id, a_interface_id, b_interface_id, kind, quality | kind: wired / radio |
| `vlan` | id, site_id, vid, name, purpose | |
| `port_role` | interface_id, mode, pvid, tagged_vlans | Desired state VLAN |
| `client` | id, tenant_id, mac, hostname, last_ip | |
| `client_location` | client_id, interface_id, vlan, valid_from, valid_to | Historie polohy |
| `metric_*` | time, device_id / interface_id / client_id, hodnoty | Timescale hypertabulky |
| `backup` | id, device_id, taken_at, kind, path, sha256, diff_from | |
| `change` | id, device_id, user_id, script, status, rollback_at | Fronta a historie změn |
| `audit_log` | id, time, user_id, tenant_id, action, target, before, after | Append-only |
| `user`, `role_binding` | user_id, role, scope (tenant / site) | RBAC |

## Další vylepšení

### Bezpečnost

| Vylepšení | Co řeší | Priorita |
| --- | --- | --- |
| PAM: Winbox/SSH jen přes controller | Technik nezná hesla zařízení; relace přes controller s nahráváním a časovým limitem | Vysoká |
| Baseline profil + compliance skóre | Pravidelná kontrola hardeningu, hlášení odchylek, volitelně automatická náprava | Vysoká |
| Schválení čtyřma očima | Firmware rollout, změna firewallu nebo mgmt VLAN na víc zařízeních vyžaduje druhou osobu | Vysoká |
| Rotace hesel a certifikátů | Servisní účty a klientské certifikáty automaticky obnovované, např. 90 dní | Vysoká |
| Šifrovaná offsite záloha controlleru | Záloha DB, klíčů a CA mimo server; testovaná obnova | Vysoká |
| Webové UI jen z VPN / admin sítě | Útočná plocha z internetu je jen check-in API | Vysoká |
| CVE hlídání RouterOS | Porovnání verzí zařízení s databází zranitelností | Střední |
| Detekce rogue DHCP / rogue AP | Alert na neznámý DHCP server, wifi scan proti podvrženým SSID | Střední |
| Neznámý klient na mgmt VLAN / access portu | Alert při nové MAC; později 802.1X přes RADIUS controlleru | Střední |
| Detekce smyček a MAC flappingu | Z bridge host historie a STP topology changes | Střední |
| Penetrační test a threat model | Před ostrým nasazením u zákazníků | Střední |

### Funkce

- Šablony konfigurace (profily) per lokalita a role zařízení.
- Notifikace: e-mail, Nextcloud Talk (webhook bota), Wazuh; potlačení duplicit a eskalace.
- Vzdálený PoE restart AP a portů přímo z mapy.
- Půdorysy budov s umístěním AP a heatmapou klientů.
- Bandwidth test mezi zařízeními a z gatewaye ven.
- Read-only portál pro zákazníka (pozdější fáze; UI je zatím jen pro admina).
- Inventář: sériová čísla, záruky, umístění, nákupní data.
- Veřejné REST API controlleru pro integrace.

## Roadmapa

| Fáze | Obsah |
| --- | --- |
| F0 Základ (MVP) | Koncentrátor, adopce, check-in, tunel per zařízení; RBAC + MFA, audit log, šifrovaná tajemství, zálohy |
| F1 Monitoring | Polling, TimescaleDB, dashboard; alerty (offline, chyby portů, STP, CPU/RAM), notifikace |
| F2 Topologie | Mapa ze sousedů a MAC tabulek, poloha klientů, VLAN přehled; IPFIX, provoz per klient |
| **Brána** | Rollback ověřený v laboratoři na všech typech zařízení |
| F3 Správa | Desired state + rollback, VLAN konfigurace, drift; firmware rollout, PAM, schvalování |
| F4 WiFi a compliance | CAPsMAN (obě generace), PtP; baseline compliance, CVE, rogue DHCP/AP |

Fáze F0–F2 jen čtou ze zařízení, takže nemůžou nic rozbít; riziko výpadku nese až F3.

### Stav k 18. 10. 2026

| Fáze | Hotovo | Zbývá |
| --- | --- | --- |
| F0 | vše kromě vlastní CA/klientských certifikátů; `mtc-admin doctor`, `device-check` | klientské certifikáty SSTP |
| F1 | inventura, metriky + grafy, alerty (offline, tunel, REST, CPU/RAM, porty, half-duplex, DHCP pool, NTP, zálohy, verze, bezpečnost), notifikace (webhook, Talk, e-mail), stav workeru | TimescaleDB není potřeba (hodinové agregace v PostgreSQL) |
| F2 | topologie, klienti s polohou a historií 90 dní, hledání, VLAN analýza, porty (rychlost/PoE/VLAN/STP), STP přehled, Wi-Fi přehled | IPFIX / provoz per klient |
| Brána | – | ověřit rollback (test-plan 9b, body 5–6) |
| F3 | NTP plány se schválením; aktualizace RouterOS/RouterBOOT jednotlivě i postupně po lokalitě; release notes; úprava zařízení; správa uživatelů | rollback, VLAN aplikace, firewall, desired state |
| F4 | bezpečnostní audit konfigurace (baseline) | správa CAPsMAN/SSID, PtP, CVE, rogue DHCP/AP |

## Implementace F0 – rozhodnutí a odchylky od návrhu

| Téma | Návrh | Implementace | Důvod |
| --- | --- | --- | --- |
| Web framework | FastAPI | Starlette (FastAPI je nad ním) | Celý stack z Debian apt, bez PyPI |
| DB vrstva | SQLAlchemy + Alembic | psycopg + ruční SQL + vlastní migrátor (`sql/NNNN_*.up.sql`) | Méně vrstev, RLS a triggery jsou v SQL stejně |
| Autentizace check-inu | HMAC podpis | Bearer klíč (256 bitů, v DB hash) přes ověřené TLS | RouterOS skriptování neumí HMAC |
| Klientské certifikáty SSTP | Ano | Zatím ne (unikátní heslo per zařízení + ověřený certifikát serveru) | Další krok; vlastní CA je v plánu |
| REST koncentrátoru | – | Port 8443, jen z IP controlleru, pinning otisku certifikátu | 443 patří SSTP |
| Správa do tunelu | Routa na controller na zařízení | Koncentrátor src-natuje controller na 10.200.0.1 | Zařízení nepotřebuje routu, check-in nikdy neskončí v tunelu, zařízení nevidí IP controlleru |
| Ověření zařízení | – | Otisk certifikátu www-ssl hlásí zařízení přes autentizovaný check-in, REST přes tunel ho pinuje | Žádná slepá důvěra (TOFU) |
| Servisní účet na zařízení | – | `mtc-ctl`, skupina `mtc` (api, rest-api), přihlášení jen z 10.200.0.1 | Cizí účet stejného jména se nepřepíše |
| Příkazy | Fronta skriptů | Fronta `kind + params`, skript se renderuje až při doručení | Tajemství nejsou ve frontě, jen šifrovaně v `device_secret` |
| Failover koncentrátoru | Skript na zařízení | Řídí controller: 5 check-inů s neběžícím tunelem → příkaz k přepnutí | Logika na jednom místě; routy /32 přes aktivní koncentrátor udržuje worker (`tunnel.manage_routes`, modul `routes.py`, jen vlastní routy `proto 186`, CAP_NET_ADMIN drop-in) |

## Sledování nových verzí RouterOS

- Dostupnou verzi zjišťuje každé zařízení samo ve svém kanálu (`check-for-updates`
  přes REST, jednou za 24 h); controller ji vidí v inventuře (`update`).
- Známé problémy verzí (`ros_versions.KNOWN_ISSUES`) se zobrazují u zařízení; aktualizaci
  na verzi s kritickým problémem controller odmítne.
- Changelogy (`releases.py`, tabulka `ros_release`, migrace 0005) stahuje worker jednou
  denně z download.mikrotik.com pro všechny mezilehlé verze přechodů ve flotile.
  Globální data: číst smí každý, zapisovat jen provozovatel (RLS, kontrola 15).
  U zařízení se ukazují důležité změny a změny komponent, které zařízení používá.

## DHCP snooping a cizí DHCP servery

Bridge s `dhcp-snooping=yes` zahodí DHCP odpovědi (OFFER/ACK) z portu bez
`trusted=yes`. Trusted musí být port, kterým vede cesta k legitimnímu DHCP
serveru, a ten je na každém switchi jiný. Controller ho proto počítá z topologie
lokality (`dhcpguard.py`):

- **zdroje DHCP**: DHCP servery a relay na spravovaných zařízeních; cíl relay
  (např. Windows DHCP) se dohledá podle IP mezi adresami zařízení a v tabulce
  klientů (zařízení + port); DHCP klient switche/AP na bridgi (jeho server);
  ruční zdroje v politice lokality `dhcp_snooping` (zařízení, port, IP),
- **graf** spravovaných zařízení ze sousedů MNDP/LLDP s porty na obou koncích,
- **trusted** = první port na cestě k danému zdroji (jen porty v bridgi),
  snooping jen na bridgích, kudy DHCP teče (trusted port nebo lokální server/relay),
- při neznámé cestě nebo nedohledaném serveru se plán pro zařízení nevytvoří
  (snooping by DHCP odřízl); existující trusted porty se nikdy neruší,
- na routerech s DHCP serverem plán přidá `/ip dhcp-server alert` (comment `mtc`);
  `unknown-server` v inventuře → kritický alert `rogue_dhcp`.

Pořadí aplikace: trusted porty → `dhcp-snooping=yes` → alert; návrat opačně.
Plán jde přes commit-confirm, ale **výpadek DHCP správu neodpojí** (tunel jede
dál), takže automatický návrat chybu v DHCP nezachytí – proto jen při známé
cestě a s ověřením na labu (test-plan 9b, bod 9). HW podpora snoopingu je
dokumentovaná pro CRS3xx/CRS5xx/CCR2116/CCR2216, u ostatních plán varuje.

## DHCP leases a statické IP

Statické IP = rezervace v DHCP serveru MikroTiku (statický lease). Přehled serveru
(`leases.py`, Lokalita → Sítě a DHCP → klik na počet leases) spojuje:

- leases daného serveru (rezervace, dynamické) s popisem, DHCP options,
  address-listy a blokováním,
- zařízení s **ručně nastavenou IP** – jsou v ARP v podsíti, ale ne v leases,
- výrobce podle MAC z registru IEEE (Debian balík `ieee-data`, `oui.py`;
  náhodné „soukromé“ MAC se poznají podle lokálně administrovaného bitu),
- polohu z korelace klientů (switch + port, AP + SSID + signál),
- **poznámku** z controlleru (`client_note`, per tenant a MAC – na zařízení se nepíše),
- mapu adres podsítě (do /22), konflikty (stejná IP na více MAC) a ruční IP v poolu,
- návrh volné adresy mimo pool.

Změny jsou plán modulu `dhcp` (observe/manage) s návratovým skriptem a
commit-confirm: dynamický lease → `make-static` + `set`, nová rezervace → `add`,
zrušení → `remove` (návrat ho vrátí se všemi hodnotami), nová DHCP option
`/ip dhcp-server option add … comment="mtc"` (hodnoty: IP `'a.b.c.d'`, text `s'…'`, hex `0x…`).
Kontroly: IP v podsíti, ne brána/síť/broadcast, nepoužitá jiným leasem ani v ARP.
Otisk plánu počítá jen statické leases a options (dynamické se mění pořád).

### Kontrola v konfiguraci po změně (prosinec 2026, `planverify.py`)

Potvrzení od zařízení (ack, potvrzení spojení u bezpečných změn) říká jen, že skript doběhl. Plán proto při vzniku
dostane `verify` – druh a požadovaný stav (port + desired, víc portů, lease, síť DHCP, NTP, opravené nálezy
bezpečnosti). Po úspěšné aplikaci má `verify_status = pending`; worker (`plan-verify`) u plánu ve stavu
`applied` počká SETTLE (60 s) po aplikaci/potvrzení, vynutí plnou inventuru (`inventory_full_at = NULL`) a po ní
plán spočítá znovu ze stejného požadovaného stavu. Nic nezbývá → `ok`; zbývají změny → `failed`
s jejich výpisem (`verify_detail`), audit `plan.verify_failed` a alert `change_not_applied` (7 dní); bez
inventury do 30 min → `unverified`. Historie změn u zařízení ukazuje „✓ ověřeno“ / „▲ neprojevila se“ a v rozkliku,
co se neprojevilo. Migrace 0065. Moduly bez `verify` (převzetí do řízení, Wi-Fi, tabulky, bond, VLAN příprava,
snooping) se takhle neověřují – zatím; převzetí má vlastní sladění.

### RouterBOOT: ověření po restartu (prosinec 2026)

Krok s RouterBOOT dřív skončil „hotovo“, jakmile zařízení potvrdilo příkaz a po restartu se ohlásilo – i když
`/system routerboard upgrade` nic neudělal (typicky device-mode `routerboard=no`, výchozí od 7.17). Teď:
příkaz `firmware` při chybě zapíše do /log důvod s hodnotou device-mode a skončí `failed`; po restartu controller
vynutí plnou inventuru (`inventory_full_at = NULL`) a porovná `current-firmware` s `upgrade-firmware`. Nesedí-li,
nebo příkaz selhal, krok dostane stav **fw_failed** („RouterBOOT neprošel“) s důvodem a úloha pokračuje dalším
zařízením (RouterOS je v pořádku). Bez inventury do 15 min (`FW_VERIFY`) je krok hotový s poznámkou „neověřeno“.
Kandidát s `device_mode.routerboard = false` má v tabulce štítek „device-mode“ s návodem na povolení.

## Klienti → Adresy (IPAM, maketa 40)

Modul `addrplan.py` (jméno `ipam.py` patří přidělování tunelových adres), API `GET …/sites/{s}/ipam[?cidr=]`,
`GET …/ipam` (celý zákazník) a `GET …/ipam?q=` (hledání), evidence `POST …/sites/{s}/ipam/reserve`,
`POST …/sites/{s}/ipam/subnets`, `POST …/ipam/subnets` (plán zákazníka), `DELETE …/ipam/reserve/{id}` a
`…/ipam/subnets/{id}`. Migrace 0064: `ipam_subnet` (site_id NULL = plán zákazníka) a `ipam_reserve` (rozsah do 256
adres), obě s RLS. Změny evidence mají audit (`ipam.*`); vyhrazení smí operátor, podsítě a plán správce.

- **Podsítě lokality**: vnitřní sítě z adres rozhraní (`dhcpguard.site_networks`; stejná podsíť na víc zařízeních →
  přednost má ta s DHCP serverem, pak brána), WAN bloky bran (adresy na WAN rozhraních) a podsítě jen pro evidenci.
  Obsazenost = známé adresy v podsíti (rozhraní, leases, ARP, klienti za 30 dní, vyhrazení).
- **Adresy podsítě** (`addresses`): původ podle přednosti infrastruktura > rezervace (statický lease) > dynamický lease
  > ručně (ARP nebo klient bez leasu) > vyhrazená v controlleru. **Konflikt** = víc různých MAC aktivně na jedné IP
  (ARP, lease ve stavu bound, klient viděný za poslední hodinu); vrací se s jménem a polohou každé MAC. Ruční IP
  v poolu, rezervace nevídaná 90 dní (lease není bound a controller klienta neviděl), volné adresy mimo pool, které
  nikdo neměl 30 dní. Mapa do /22.
- **Celý zákazník**: podsítě všech lokalit, překryvy mezi lokalitami (bez WAN), plán (supernet) s obsazeností a první
  volnou /24. Překryv s jinou lokalitou se ukazuje i ve Zjištěních lokality.
- Rezervace v DHCP se odsud nepíše: tlačítko otevře editor leasu v Nastavení → Sítě a DHCP (plán modulu dhcp
  s návratem). Editor leasů tam zůstal – je to nastavení DHCP serveru; Adresy jsou přehled a evidence.
- **Zaplněný pool**: alert `dhcp_pool_full` má práh a vypínač u lokality (`flow_watch.pool_full`, `pool_full_pct`
  50–100, výchozí 90) v Nastavení → Upozornění → Hlídání.

## Postupná aktualizace lokality

`upgrades.py`, tabulka `upgrade_job` (migrace 0007, RLS, kontrola 16). Kroky v jsonb,
v lokalitě nejvýš jedna běžící úloha (unikátní index). Worker každou minutu: běžící
krok je hotový, až příkaz potvrdil `done` a zařízení se ozvalo s cílovou verzí; při
`failed` nebo po 30 min se úloha zastaví. Další krok jde přes `services.request_command`,
tedy se stejnými kontrolami jako ruční aktualizace. Pořadí podle role (ap, ptp, unknown,
switch, gateway) – restart nikdy neodřízne cestu k ještě neaktualizovaným zařízením.

## Moduly a převzetí stávající konfigurace (F1)

Controller nesmí nic převzít ani předělat sám od sebe. Platí tato pravidla:

1. **Adopce mění jen objekty `mtc`** (tunel `mtc-sstp`, účet `mtc-ctl`, skupina `mtc`,
   check-in skript, firewall pravidla s komentářem `mtc:`). Nic jiného.
2. **Inventura je jen čtení**: každých 5 minut přes REST (pinning) – systém, rozhraní,
   bridge, porty, VLAN, adresy, sousedé, NTP, hodiny, balíčky, dostupná aktualizace.
   Hesla se nečtou (uživatelé, PPP secrety, wifi klíče) a klíče s hesly se filtrují.
3. **Zálohy**: denně `/export show-sensitive` přes REST, uložené šifrovaně. Změna
   konfigurace mimo controller se zapíše do auditu (`device.config_changed`, drift).
4. **Režim modulu per zařízení**: `observe` (výchozí – jen hlásí odchylky) nebo
   `manage` (smí zapisovat). Přepnutí smí jen tenant_admin a je auditované.
5. **Změny jen přes plány**: požadovaný stav → diff proti inventuře → plán (skript +
   popis) → schválení → doručení frontou příkazů → potvrzení. Plán je vázaný na
   konkrétní stav zařízení (`basis_sha`); když se zařízení mezitím změní, plán propadne.
   Pro moduly v `security.four_eyes_modules` (výchozí jen firewall) musí schválit
   jiný uživatel než autor.

### VLAN a bridge

Cílový model: **jeden bridge s `vlan-filtering=yes`**, tagování v `/interface bridge vlan`,
přístupové porty přes `pvid`, L3 přes VLAN rozhraní na bridge, `ingress-filtering`
zapnutý. Analýza (`analysis.analyze_vlan`) hlásí:

| Kód | Závažnost | Význam |
| --- | --- | --- |
| `multiple_bridges` | warning | víc bridgů s porty (legacy) |
| `vlan_iface_bridged` | warning | VLAN rozhraní jako port bridge (legacy) |
| `vlan_on_physical` | warning/info | VLAN rozhraní na fyzickém portu (v bridge = obchází ho) |
| `nested_bridge` | error | bridge jako port jiného bridge |
| `bridge_vlan_without_filtering` | warning | VLAN na bridge bez filtrování |
| `bridge_not_tagged` | error | VLAN rozhraní na bridge, ale bridge v té VLAN není tagovaný |
| `ingress_filtering_off` | warning | riziko VLAN hoppingu |

Legacy zapojení se **nepředělává automaticky**. Pro vzor „bridge na každou VLAN + VLAN
rozhraní na trunku" umí controller vygenerovat **náhled migrace** (kroky + skript);
složitější zapojení vrací důvody, proč automaticky nejde. Spouštění migrace přijde,
až bude ověřené v laboratoři (s rollbackem, od nejvzdálenějšího zařízení, v okně údržby
a s ohledem na HW offload – na některých starších čipech vlan-filtering přepne provoz na CPU).

### NTP

Politika lokality: primární zařízení (synchronizuje upstream, typicky `tik/tak.cesnet.cz`,
a běží jako NTP server), ostatní zařízení berou čas z primárního (adresa ve stejné síti)
s prvním upstreamem jako zálohou, všude stejná časová zóna. U klientů se NTP server
nemění. NTP je první zápisový modul – ověřujeme na něm celý mechanismus plánů.

### Historie portů (Time Machine)

`porthistory.py` při každé úplné inventuře (obsahuje `interfaces`) porovná stav
fyzických portů s předchozí inventurou a změny zapíše do `port_event` (retence
90 dní). Vlastnost se porovná jen tehdy, když její zdrojová sekce je v obou
inventurách – selhání jednoho REST dotazu nevyrobí falešné události. Výpadky
linky mezi inventurami se poznají z přírůstku `link-downs`.

### Firewall

Zobrazení jako zone-based firewall UniFi (`firewall.py`, jen čtení): zóna = vlastní
`/interface list`, buňka matice zdroj → cíl = chain `forward`, zdroj → Router =
`input`. Rozhoduje první pravidlo platné pro celou dvojici zón bez dalších podmínek
(port, protokol, adresa, čas, ipsec…); podmíněná pravidla před ním jsou výjimky,
bez pravidla platí výchozí accept. `established,related` a `invalid` se ukazují zvlášť.
Členem zóny může být rozhraní nebo jiný seznam (rozvine se o jednu úroveň);
`!LAN` = všechny zóny kromě LAN. Pravidla s `in-interface` mimo zóny se ukazují
jen v seznamu pravidel.

Plán správy:

1. address-listy spravované controllerem (např. management sítě),
2. vlastní chainy `mtc-*` + jump pravidla, zbytek firewallu ruční,
3. plná správa se šablonami jen tam, kde ji admin výslovně zapne.

### Verze RouterOS

Worker denně nechá zařízení zkontrolovat dostupnou verzi v jeho kanálu
(`/system/package/update/check-for-updates`). Tabulka známých problémů verzí
(`ros_versions.py`) se zobrazuje u zařízení. Hromadný rollout aktualizací je F3.

## Řízený režim lokality (F5)

Stav: **F5a (switch) a F5b (Wi-Fi přes CAPsMAN) implementováno**, čeká na ověření v labu (test-plan 9c, 9d); F5c–F6 jsou návrh.
Cíl: uživatel neřeší bridge, VLAN tabulky
ani CAPsMAN. Nadefinuje sítě lokality, zařízením dá roli a controller z toho sám spočítá
a nasadí celou konfiguraci. Vychází z UniFi, ale bez věcí, které na MikroTiku nejdou
spolehlivě automatizovat.

### Rozsah první verze

| Téma | V první verzi | Později |
| --- | --- | --- |
| Zařízení | RouterOS v7 s ethernet/SFP porty; Wi-Fi jen balíček `wifi-qcom` / `wifi-qcom-ac` (nové `/interface/wifi`) | starý balíček `wireless` (`/caps-man`) – takové AP půjde jen jako switch |
| Role | **switch**, **AP + switch**, **CAPsMAN** (příznak na jednom zařízení lokality) | **router + firewall** (VLAN rozhraní, DHCP servery, zóny) |
| Brána lokality | cizí / stávající router; sítě (VLAN, podsíť, DHCP) poskytuje on | spravovaný MikroTik jako gateway ze stejné definice sítí |
| Sítě na trunkách | všechny sítě lokality na všech trunkách | prořezávání (jen VLAN potřebné za portem) |

Stávající režim „sledování + moduly“ zůstává pro zařízení, která převzít nechceme
(cizí konfigurace, routery zákazníka). Zařízení je buď **sledované**, nebo **řízené**;
řízené má celou konfiguraci od controlleru.

### Záměr lokality (co zadává uživatel)

1. **Sítě**: jméno, VLAN ID, účel (`mgmt`, `lan`, `hoste`, `iot`, `kamery`, `voip`),
   podsíť a brána (informativně – pro DHCP snooping, kontrolu klientů a později router).
   Právě jedna síť je `mgmt`.
2. **Wi-Fi sítě (SSID)**: SSID, heslo (šifrovaně, SecretBox), síť (= VLAN), pásma
   (výchozí 2,4 + 5 GHz pod jedním SSID; `iot` jen 2,4 GHz), hostovská izolace klientů
   (výchozí pro `hoste`). Na rádio nejvýš 4 SSID (každé SSID = vlastní beacony).
3. **Výchozí síť přístupových portů** (typicky `lan`) a případné výjimky na portech
   (stávající profily portů – převedou se z čísel VLAN na odkazy na sítě).
4. **Role zařízení**: switch / AP + switch; CAPsMAN lze zapnout na jednom zařízení
   lokality. Role AP jde vybrat až když lokalita CAPsMAN má (a zařízení má podporovaná rádia).

Pomocník „Načíst ze stávající sítě“ předvyplní sítě z inventury (VLAN rozhraní, adresy,
DHCP servery na gatewayi – `dhcpguard.site_networks`), uživatel jen potvrdí a pojmenuje.

### Převzetí zařízení

Po adopci se zařízení klasifikuje podle inventury:

| Třída | Poznávací znaky | Převzetí |
| --- | --- | --- |
| `factory` | defconf nebo prázdná konfigurace | rovnou |
| `simple` | jeden bridge, žádné VLAN, žádné routování kromě DHCP klienta | rovnou |
| `conforming` | jeden bridge s vlan-filtering odpovídající modelu | jen po výslovném potvrzení (čistá konfigurace) |
| `custom` | firewall, NAT, PPPoE, víc bridgů, VPN, routovací protokoly, cizí wifi | jen po výslovném potvrzení se seznamem, co zanikne |

Převzetí **nepřepisuje konfiguraci po kouscích**, ale nasadí ji celou načisto – výsledek je
deterministický a nezáleží na tom, co na zařízení bylo:

1. Záloha `.backup` (s heslem) a `export show-sensitive` do controlleru i na flash zařízení.
2. Controller vygeneruje `mtc-bootstrap.rsc`: celá cílová konfigurace **včetně adopčních
   objektů** (SSTP klient, `mtc-ctl`, certifikát REST, check-in, firewall `mtc:`).
3. `/system reset-configuration no-defaults=yes skip-backup=yes run-after-reset=mtc-bootstrap.rsc`.
4. Bootstrap nejdřív počká na rozhraní (jako defconf: smyčka s `:delay` dokud nejsou porty),
   pak nastaví vše, naplánuje **návrat**: když do N minut (výchozí 10) nepřijde potvrzení
   z controlleru, `/system backup load` původní zálohy. Na konci smaže sám sebe
   (obsahuje tajemství).
5. Zařízení se ozve přes tunel → controller ověří (REST, sousedé, porty) → potvrdí → hotovo.

K ověření v labu: co reset dělá s certifikáty a soubory na flash (cert REST se v bootstrapu
vytváří znovu, `.rsc` a `.backup` na flash zůstávají), časování `run-after-reset` na
switchích CRS a chování `backup load` jako návratu.

Po převzetí controller hlídá drift (export vs. vygenerovaná konfigurace). Ruční změna
na zařízení → alert a plán „vrátit do záměru“ ke schválení, nic automaticky.

### Cílová konfigurace switche

- Jeden `bridge` se všemi ethernet a SFP porty, `vlan-filtering=yes`, `protocol-mode=rstp`,
  `igmp-snooping=yes`, `dhcp-snooping=yes` (trusted jen uplink), HW offload zachován
  (CRS3xx/5xx umí vlan-filtering v HW; u zařízení bez HW VLAN controller upozorní,
  že provoz jde přes CPU).
- **Management**: L3 jen v síti `mgmt` – `vlan-mgmt` na bridgi (nebo bridge sám, když
  je mgmt nativní), DHCP klient nebo statická adresa z IPAM. Žádná jiná IP.
- **Uplink**: port směrem k bráně. Před převzetím se určí z inventury: port, na kterém
  bridge host tabulka vidí MAC výchozí brány (u RSTP root port). Bootstrap musí zachovat
  přesně ten způsob, kterým zařízení dnes dosáhne internetu (nativní / tagovaná mgmt),
  jinak se neozve – to kontroluje controller před vygenerováním.
- **Trunky** = uplink + porty se sousedem, který je spravovaný MikroTik nebo hlásí
  přes LLDP/MNDP schopnost `bridge`/`wlan-ap`: všechny sítě tagované, mgmt podle volby
  lokality nativně (`pvid`) nebo tagovaná, `ingress-filtering=yes`.
- **Přístupové porty** = vše ostatní: `pvid` výchozí sítě, `frame-types=admit-only-untagged-and-priority-tagged`,
  edge port, loop protect.
- Neznámý hloupý switch (víc MAC na portu, bez LLDP) zůstává přístupový – bezpečnější.

### Automatická distribuce VLAN

Topologie lokality (MNDP/LLDP, `dhcpguard.site_graph`) je strom od brány. Pro každé
řízené zařízení se z ní spočítá role portů (výše) a z ní bridge VLAN tabulka:

```
pro každou síť v:
  tagged   = trunky, na kterých v není nativní  (+ bridge, pokud v = mgmt a je tagovaná)
  untagged = přístupové porty s pvid v + trunky s nativní v
```

Protože v první verzi jdou na trunky všechny sítě, přidání sítě = plán na všechna řízená
zařízení lokality (od nejvzdálenějšího, s návratem). Nový spravovaný soused na přístupovém
portu → plán „port → trunk“; jen **přidává tagované VLAN a zachovává pvid**, takže stávající
provoz na portu nepřeruší. Tuhle třídu změn může lokalita povolit aplikovat automaticky
(volba „automaticky rozšiřovat trunky“); vše ostatní jde přes schválení.

Kontroly před aplikací: VLAN sítě musí existovat na uplinku brány (z inventury brány,
pokud je sledovaná; jinak upozornění „ověř na routeru“), mgmt cesta k controlleru se
nesmí změnit, mezi řízenými zařízeními nesmí být neřízený hop s neznámým VLAN chováním.

### Wi-Fi: CAPsMAN, AP + switch

Proč CAPsMAN a ne konfigurace každého AP zvlášť: podle dokumentace MikroTiku klient
roamuje s 802.11r (FT) jen mezi AP řízenými **stejnou instancí RouterOS**. Bez CAPsMANu
by FT fungovalo jen mezi rádii jednoho AP.

- **CAPsMAN host**: doporučí se nejstabilnější zařízení (core switch / root bridge),
  ne AP. Potřebuje IP v `mgmt`. Nová `wifi` CAPsMAN umí jen lokální forwarding, takže
  provoz klientů jde přímo z AP do bridge – CAPsMAN není v datové cestě.
- **Na CAPsMANu** (vše s komentářem `mtc`):
  - `/interface wifi security` per SSID: `authentication-types=wpa2-psk,wpa3-psk`,
    `ft=yes ft-over-ds=yes`, `ft-mobility-domain` odvozený z SSID, `management-protection=allowed`;
  - `/interface wifi datapath` per síť: `bridge=bridge vlan-id=<VID>`, u hostů `client-isolation=yes`;
  - `/interface wifi steering`: `rrm=yes wnm=yes` (802.11k/v), společná `neighbor-group` pro SSID;
  - `/interface wifi channel` + `configuration` **per rádio** (kanál a šířka z plánu níže),
    `country=Czech Republic`;
  - `/interface wifi provisioning` per rádio podle `radio-mac`: master = první SSID,
    slave = ostatní SSID pro dané pásmo;
  - `/interface wifi capsman set enabled=yes` jen na `vlan-mgmt`, certifikáty `auto`,
    `require-peer-certificate=yes` po prvním spárování (CAP se nedá podvrhnout).
- **Na AP + switch**: konfigurace switche (výše) + `/interface wifi cap set enabled=yes
  caps-man-addresses=<IP CAPsMANu v mgmt> discovery-interfaces=vlan-mgmt
  slaves-datapath=... lock-to-caps-man=yes`. Uplink AP je trunk se všemi sítěmi, datapath
  `vlan-id` z rádia udělá přístupový port dané sítě.
- Rádia na samotném CAPsMAN hostu se řídí stejným CAPsMANem (CAP na `127.0.0.1` – ověřit v labu).

K ověření v labu: dynamické položky bridge VLAN pro wifi rozhraní s `datapath.vlan-id`,
chování CAP při výpadku CAPsMANu (jak dlouho drží SSID), FT s WPA3 a starými klienty
(volba „FT vypnout“ per SSID jako únik).

### Algoritmus přidělení pásem a kanálů

Rozšíření současného `channels.py` (dnes: všechny AP lokality se slyší, šířka podle počtu AP).

**Vstupy**

- Rádia řízená CAPsMANem lokality, pásma, současný kanál, počet klientů a provoz.
- **RF graf**: noční sken v okně údržby – AP po jednom, každé rádio krátce `/interface wifi scan`
  (přeruší jen to jedno rádio na pár sekund). Z toho RSSI každé dvojice našich AP
  a vytížení kanálů cizími sítěmi. Bez skenu se použije konzervativní předpoklad
  „všechny AP lokality se slyší“ (dnešní chování).
- Politika: povolené kanály EU (36–64, 100–116, 132–140; bez 120–128 meteoradarů),
  DFS ano/ne, maximální šířka.

**Postup (per lokalita a pásmo)**

1. **Hrany**: dvojice AP s RSSI ≥ −82 dBm se ruší, váha roste se signálem
   (−82 → 1, −65 a víc → 4).
2. **Šířka 5 GHz**: nejširší z 80/40/20 MHz, pro kterou počet nepřekrývajících se kanálů
   ≥ (nejvyšší počet silných sousedů jednoho AP + 1). Šířka se tak řídí hustotou,
   ne celkovým počtem AP – 40 AP v rozlehlé budově může jet na 80 MHz.
3. **Barvení grafu (DSatur)**: AP v pořadí „nejvíc už obarvených sousedů, pak nejvíc
   klientů“; každý dostane kanál s nejnižší cenou:
   `cena = Σ váha souseda na překrývajícím se kanálu + cizí vytížení kanálu
   + penále DFS (vyšší u AP označených jako kritické a u AP s historií radaru)
   + penále změny (setrvačnost – současný kanál má slevu)`.
4. **Lokální zlepšení**: opakovaně zkusit pro každé AP lepší kanál; přijmout jen když
   celková cena klesne o víc než práh (např. 15 %) – jinak nic neměnit. Žádné cyklení
   kanálů noc co noc.
5. **2,4 GHz**: jen 1/6/11 a 20 MHz, stejné barvení. Když AP má víc silných sousedů
   na všech třech kanálech, doporučí se na části AP 2,4 GHz vypnout (ta, jejichž oblast
   pokryjí sousedé) – jen doporučení.
6. **Rozdělení klientů mezi pásma**: jedno SSID pro obě pásma, 802.11k/v steering,
   vysílací výkon 2,4 GHz o ~6 dB nižší než 5 GHz (klient sám preferuje 5 GHz a pokrytí
   obou pásem je podobné). Volitelně „odpojit slabé klienty“ (access-list pod −80 dBm)
   proti přilepeným klientům – výchozí vypnuto.

**Výstup a nasazení**: plán s porovnáním před/po (počet kolizí, vážená cena), změny jdou
přes konfiguraci rádia na CAPsMANu, v okně údržby, nejvýš třetina AP najednou (změna kanálu
na chvíli odpojí klienty). První výpočet při zapnutí CAPsMANu, pak jednou za noc jen
když se graf změnil (nové AP, nový cizí silný soused).

### Datový model (nové tabulky, vše s `tenant_id` a RLS)

| Tabulka | Klíčové sloupce |
| --- | --- |
| `site_network` | site_id, name, vlan_id (unikátní na lokalitě), purpose, subnet, gateway |
| `site_ssid` | site_id, network_id, ssid, psk (SecretBox, kontext id SSID), bands, isolation, ft, enabled |
| `site_intent` | site_id, mgmt_native (bool), default_access_network, capsman_device_id, auto_trunk (bool), wifi policy (DFS, max šířka, kritická AP) |
| `device` | + `managed` (sledované / řízené), role rozšířit o `ap_switch` |
| `wifi_scan` | device_id, radio, seen_bssid, rssi, channel, scanned_at (retence pár dní) |

### Fáze

1. **F5a – switch**: sítě lokality, převzetí (bootstrap s návratem), automatické porty
   a VLAN, drift. Lab: hEX + CRS3xx.
2. **F5b – Wi-Fi**: CAPsMAN host, AP + switch, SSID ze sítí, FT/k/v, plán kanálů
   bez skenu (dnešní předpoklad + šířka podle hustoty).
3. **F5c – RF**: noční sken, RF graf, DSatur + lokální zlepšení, výkon 2,4 GHz.
4. **F6 – router + firewall**: z téže definice sítí VLAN rozhraní, DHCP servery, zóny.

### Implementace F5a – rozhodnutí a odchylky od návrhu

| Téma | Implementace | Důvod |
| --- | --- | --- |
| Záměr lokality | `site_policy` module `intent` (sítě, `mgmt_vlan`, `mgmt_native`, `access_vlan`, `auto_trunk`), validace `intent.py` | jeden dokument, bez nové tabulky; SSID s hesly přijdou do vlastní tabulky (F5b) |
| Výjimky zařízení | tabulka `device_intent` (porty pod současnými jmény, management dhcp/static) | RLS jako ostatní data tenanta |
| Management na zařízení | L3 přímo na bridgi, bridge `pvid` = VLAN managementu (netagovaný člen) | stejné pro nativní i tagovanou mgmt a i pro VLAN 1; žádné VLAN rozhraní |
| Způsob adresy | když výjimka nic neříká, zachová se dnešní (DHCP / statická z inventury) | zařízení se po převzetí musí ozvat |
| Trunk | uplink + porty se sousedem MikroTik nebo LLDP schopností bridge/wlan-ap; telefony (telephone) ne | IP telefony hlásí bridge kvůli průchozímu portu |
| Převzetí | plán `takeover`: příkaz udělá `.backup` s náhodným heslem (SecretBox), stáhne bootstrap z `/api/checkin/bootstrap?id=` (jen pro příkaz ve stavu sent) a po ack `reset-configuration keep-users=yes no-defaults=yes run-after-reset` | konfigurace načisto, deterministický výsledek |
| Návrat | bootstrap nejdřív uloží `mtc-revert` (komentář `mtc-takeover`) + tik; po 12 min bez potvrzení `backup load`; chyba konfigurace = návrat hned | polovičatou konfiguraci nesmí jít potvrdit |
| Potvrzení | check-in hlásí `tk=1` (běží bootstrap); controller potvrdí až s `tk=1` a běžícím tunelem; potvrzení na zařízení ověří značku – po návratu ze zálohy selže → `rolled_back` | ozvání staré konfigurace nesmí převzetí potvrdit |
| Certifikát REST | při `tk=1` controller přijme nový otisk (auditováno), při návratu obnoví původní | reset může certifikát smazat |
| Sladění | plán `switch` = rozdíl modelu proti inventuře (porty bridge, položky VLAN, loop protect) s commit-confirm; jen-přidávající plány se při `auto_trunk` schválí samy | automatická distribuce VLAN bez rizika přerušení |
| Flash | soubory převzetí jdou do `flash/`, pokud zařízení tuhle složku má | jinak by v RAM nepřežily restart |

Otevřené (po labu): drift řízených zařízení (alert na ruční změnu), sladění spouštěné workerem
po inventuře (dnes tlačítkem), hardening vstupu na řízeném switchi, CAPsMAN a SSID (F5b).

### Implementace F5b – Wi-Fi přes CAPsMAN

| Téma | Implementace | Důvod |
| --- | --- | --- |
| SSID | tabulka `site_ssid` (migrace 0014, RLS, checks 22): SSID, síť (VLAN), pásma, izolace, FT, zapnuto; heslo jen šifrované (SecretBox, kontext `ssid:<id>`) | tajemství nikdy v plaintextu v DB |
| Heslo ve skriptu | plán `capsman` ukládá jen token `MTCPSK<id>`; heslo se dosadí až při doručení příkazu (`wificfg.fill_secrets`, RLS tenanta) | skript plánu je v DB a v UI |
| Wi-Fi politika | v záměru `wifi`: zařízení s CAPsMANem (jen řízené zařízení lokality), země, DFS, max. šířka 5 GHz | uživatel neřeší kanály ani CAPsMAN |
| Role AP | `device_intent.role` = switch / ap; AP jde vybrat až když lokalita má CAPsMAN a zařízení má balík wifi (wifi-qcom, wifi-qcom-ac); starý `wireless` jen jako switch | jedna generace CAPsMANu |
| CAP | v bootstrapu i ve sladění: `/interface wifi cap` – discovery na bridgi (management), `caps-man-names` = identita hostitele, `lock-to-caps-man` | AP se nepřipojí k cizímu CAPsMANu |
| Manager | objekty `mtc-*` (komentář `mtc`) se nahradí celé: steering (rrm, wnm), per SSID security (WPA2/WPA3-PSK, FT + FT over DS) a datapath (bridge, vlan-id, izolace), per rádio channel + master configuration + provisioning podle radio-mac, další SSID jako slave | deterministický stav; FT funguje jen v rámci jednoho CAPsMANu |
| Kanály | `channels.plan` s politikou (max. šířka, bez DFS → zúžení, dokud se AP nevejdou vedle sebe); kanál per rádio v channel objektu | F5c doplní RF sken |
| Bez návratu | plán `capsman` nemá commit-confirm | změna Wi-Fi nemůže přerušit správu – AP jsou na drátě |

K ověření v labu: názvy vlastností steeringu (`rrm`, `wnm`), dynamické položky bridge VLAN pro
rádia s `datapath.vlan-id` na CAP, řízení vlastních rádií hostitele přes `caps-man-addresses=127.0.0.1`,
`/interface wifi radio provision`, FT s WPA3 a staršími klienty. Nové AP se do provisioningu dostane
dalším „Nasadit Wi-Fi“ (rádia se berou z inventury řízených AP).

### Skupiny AP, více hesel na SSID, VLAN rádií podle MAC

Proč: na lokalitě s desítkami AP chce správce na různých AP různé sady SSID, na cAP ax jedno
SSID s více hesly (každé heslo jiná VLAN) a starší cAP ac neumí VLAN v `datapath` (802.11ac
`vlan-id` nepodporuje) a jména jeho slave rozhraní se mění (`wifi3`/`wifi4`… podle pořadí vytvoření).

| Téma | Implementace | Důvod |
| --- | --- | --- |
| Skupiny AP | záměr `wifi.groups` `[{id, name}]` (id `g-…`), AP → skupina v `device_intent.ap_group` (migrace 0016), SSID → `site_ssid.groups` (`[]` = všechna AP); zrušená skupina vrátí SSID i AP na „všechna AP“ | skupiny jsou součást záměru, ne objekt RouterOS |
| Kde se SSID vysílá | `wificfg.manager` dává rádiu jen SSID jeho skupiny a pásma; >4 SSID na rádio varování, >8 překážka | beacony každého SSID berou vysílací čas |
| Více hesel | `multi-passphrase` skupina `mtc-mp<n>`, security jen `wpa2-psk` (WPA3 multi-passphrase neumí), FT zůstává; hesla šifrovaně jako jeden blob (kontext `ssid:<id>:ppsk`), jména a VLAN v `ppsk_meta` (bez hesel – kontrola sítí záměru bez dešifrování); ve skriptu token `MTCMP<id>X<i>`, heslo se dosadí až při doručení (jeden průchod – dosazené heslo se znovu neprohledává) | tajemství nikdy v DB ani v plánu v plaintextu |
| ax vs. ac | SSID s více hesly se na rádio bez `wifi-qcom` (čip z `packages.chip`) nedá, s poznámkou v náhledu i na kartě SSID | klient s heslem s VLAN by se na ac nepřipojil |
| VLAN rádií | datapath jen `client-isolation` (bez `bridge`/`vlan-id`); na AP skript `mtc-wifi-vlan` (scheduler 20 s) s tabulkou MAC → `pvid|tagged`: najde rozhraní podle MAC, dá ho do bridge s `pvid` (komentář `mtc-wifi`), tagovaně do VLAN z více hesel, porty `mtc-wifi` mimo tabulku odebere | jeden mechanismus pro ax i ac; MAC rozhraní jsou stálé (`slaves-static=yes`), jména ne |
| Tabulka | z inventury CAPsMANu (rozhraní CAP: MAC + `configuration`) a `config_map` posledního nasazeného plánu `capsman` (`mtc-s<n>` / `mtc-r-<mac>` → SSID); otisk tabulky v komentáři skriptu `mtc-wifi:<sha>` (inventura sekce `scripts`, jen jméno a komentář) | controller pozná, že AP má jinou tabulku |
| Sladění | worker krok `wifitable`: kde se otisk liší, plán `wifitable` (základ = otisk nainstalované tabulky) a hned schválení; stejná tabulka se 15 min po nasazení neplánuje znovu | jen porty rádií v bridgi – správu přerušit nemůže |
| Switch | `switchcfg.reconcile` nechává ne-fyzické členy VLAN (rádia) na pokoji | sladění switche nesmí rozbít Wi-Fi |
| UI | karty SSID s editorem (skupiny, více hesel, import CSV, odhalení s auditem), tabule skupin AP s přetahováním, kontextové menu (pravé tlačítko / ⋯ / klávesa Menu) na SSID, AP, skupinách, zařízeních, plánech a leasech | méně klikání, akce tam, kde je objekt |

K ověření v labu: že CAPsMAN v inventuře `/interface/wifi` ukazuje rozhraní CAP s `mac-address`
a `configuration`, syntaxe `multi-passphrase` (verze RouterOS), chování `slaves-static` po restartu
CAPu, FT s více hesly na ax (podle provozní zkušenosti funguje).

### Jméno zařízení (identity)

Jméno (`/system identity`) se zadává v controlleru: při schválení adopce (pošle se hned po
provisioningu) nebo později v přehledu (dvojklik, pravé tlačítko) a v detailu. Jen ASCII
`[A-Za-z0-9][A-Za-z0-9._-]{0,62}`, na lokalitě jedinečné. Příkaz `set_identity`; v DB se jméno
změní až po potvrzení zařízením (do té doby `identity_pending`). Běží-li na zařízení CAPsMAN
lokality, řízená AP nejdřív dostanou `caps-man-names` se starým i novým jménem (příkaz `cap_names`)
a po přejmenování už jen nové – CAP se drží CAPsMANu podle jména, Wi-Fi tak nevypadne.

### Přehled: proklik z dlaždic a reakce na problémy

Dlaždice přehledu (online, offline, čekající, alerty, aktualizace, problémy verzí, bezpečnost) se
rozkliknou na seznam zařízení s jejich problémy a s akcí k řešení přímo u problému: schválení se
jménem, zálohování, výměna Wi-Fi balíčku, aktualizace, znovu provisioning, potvrzení alertu.
Bezpečnostní nálezy (`GET /tenants/{id}/security`) s přesným vratným příkazem (vypnutí Telnetu, FTP,
HTTP WebFigu, API bez TLS, SOCKS/HTTP proxy, bandwidth serveru – `hardening.FIXES`) jde opravit
jedním klikem: plán `hardening` s commit-confirm (návrat po 5 min bez potvrzení); ostatní nálezy
nabízí ke zkopírování příkazu. www-ssl/ssh/winbox controller nikdy nevypíná.

### Klienti: popisek, ikona, logo; DHCP ze seznamu klientů; klienti v infrastruktuře

| Téma | Implementace |
| --- | --- |
| Popisek, ikona, poznámka | `client_note` (migrace 0017: `label`, `icon`), jen v controlleru; `PUT …/client-notes/{mac}` mění jen poslané klíče |
| Loga | `client_logo` (RLS, checks 24): logo výrobce (klíč = normalizované jméno z OUI, platí pro všechny jeho klienty) nebo klienta (MAC, má přednost); jen PNG/JPEG/WebP do 64 KiB s kontrolou hlavičky souboru, SVG ne. UI obrázek zmenší na 128 px. Výdej s `Content-Security-Policy: default-src 'none'; sandbox`, `nosniff` a soukromou cache |
| Bez loga | ikona z nabídky, jinak odznak s iniciálami výrobce (barva podle jména) – loga značek nedodáváme, nahrává je uživatel |
| Statická IP z Klientů | `GET …/sites/{id}/clients/{mac}/dhcp` najde DHCP server (lease s MAC, jinak podsíť IP klienta) a UI otevře editor rezervace se všemi options klienta |
| Globální DHCP options | sekce inventury `dhcp_networks`; `leases.network_plan` mění na `/ip dhcp-server network` DNS, NTP, doménu a `dhcp-option` pro všechny klienty – plán modulu `dhcp` s návratem; nová option se rovnou založí |
| Infrastruktura | `GET …/infra` vrací u zařízení klienty z posledních 10 min (MAC, popisek, logo); seznam zařízení je rozbalí, strom je s volbou „klienti“ kreslí jako listy (max. 10 na zařízení, zbytek „+N“ do Klientů) |

### Logy ze zařízení a test rychlosti

**Logy (syslog přes tunel)** – služba `mtc-syslog` (`python3 -m mtcontroller.devlog`) poslouchá UDP
`syslog.port` (5514) na `tunnel.controller_ip`. Zařízení IP controlleru nevidí: posílá na tunelovou
adresu koncentrátoru, ten paket dst-natuje na controller a zdroj (tunelová IP zařízení) zůstane –
podle něj se log přiřadí; logy od adres bez zapnutých logů se zahodí. Úroveň po zařízení nebo pro celou
lokalitu: vypnuto / chyby a varování / vše (info bez debug); na zařízení jen `/system logging action`
„mtc“ a pravidla s ní (příkaz `syslog`). Pojistka `syslog.max_lines_per_minute` (600), úklid po
`syslog.retention_days` (14), objem po dnech (`device_log_day`: řádky, bajty, zahozené) – UI ukazuje
průměr za den včetně režie tunelu. Volitelné přeposlání do SIEM (`syslog.forward = "host:port"`).
Tabulky `device_log`, `device_log_day` s RLS (migrace 0018, checks 25).

**Test rychlosti** (`bwtest.py`) – RouterOS bandwidth-test mezi dvěma online zařízeními přes REST v tunelu:
na cíli dočasný uživatel `mtc-btest` (náhodné heslo jen v paměti, povolený jen ze zdrojové adresy podle
`/ip route check`) a bandwidth-server zapnutý jen na dobu testu; po testu (i po chybě) uživatel pryč a server
v původním stavu. Výsledek (průběh po sekundách, průměr/max, CPU obou stran, ztráty) v `bw_test`;
cíl jen na adresu, kterou cíl podle inventury má. UI předem ukáže odhad spotřeby dat.

### Wi-Fi diagnostika klientů: roaming a časová osa

Když si klient stěžuje, rozhoduje **časová osa**: u kterého AP/rádia byl, s jakým signálem, kdy a jak
přešel jinam a kdy a proč se odpojil. Navíc controller z osy sám vyvodí **nálezy s radou** (`wifidiag.diagnose`):
přeskakování mezi dvěma AP (ping-pong), „lepkavý“ klient na slabém AP, opakovaná odpojení s nejčastějším
důvodem, přechody bez FT (plné přihlášení = výpadek), chyby přihlášení (staré heslo), slabý signál, nízká rychlost.

| Zdroj | Co dává | Přesnost |
| --- | --- | --- |
| události z logů (`wireless`, volba „Wi-Fi události“ u zařízení / lokality, migrace 0019 `wifi_event`) | připojení, odpojení s důvodem, roaming (FT), chyby přihlášení | na sekundu |
| vzorky registrační tabulky při inventuře (`wifi_sample`, 7 dní) | AP/rádio, SSID, signál, rychlost | inventura (5 min); změna AP = „odvozený“ přechod |

Rozhraní CAP na CAPsMANu (`cap-wifiN`) se přeloží na AP a rádio podle MAC (`iface_map`), takže je jedno, zda
události posílá CAPsMAN nebo samo AP. UI: Lokalita → Wi-Fi → „Roaming a problémy klientů“ (klienti podle
závažnosti, matice přechodů mezi AP), klik na klienta (nebo Klienti → pravé tlačítko → Wi-Fi časová osa)
otevře plavecké dráhy po AP s barvou podle signálu, značkami přechodů a odpojení a průběhem signálu s hranicí −75 dBm.

## Rychlé doručení změn

Zařízení si příkazy vyzvedává check-inem (scheduler jednou za minutu); změna s návratem
potřebuje ještě jeden check-in na potvrzení. Aby změna neběžela minuty:

- **Kick**: po schválení plánu, po ručním příkazu a po ack (další příkaz nebo potvrzení)
  controller přes REST v tunelu zavolá `/execute` s kódem check-inu – zařízení si příkaz
  vyzvedne hned (`services.kick`, na pozadí, best-effort; když tunel nejede, doručí scheduler).
  Vlastní soubory `mtc-kick[a-d].rsc` střídavě, aby si blízké check-iny nemazaly soubor příkazu.
  Provisioning se nešťouchá (mění heslo vlastního účtu mtc-ctl – to smí jen scheduler),
  převzetí se potvrzuje až po resetu.
- **Rychlá inventura**: po ack se zařízení označí k nové inventuře a worker ji mezi koly
  (každých 5 s) načte hned.
- **UI**: `GET …/devices/{id}/activity` – detail zařízení ukazuje průběh (čeká na doručení →
  zařízení provádí → čeká na potvrzení → hotovo) a po dokončení a nové inventuře se sám obnoví.

## Výchozí konfigurace podle role a ohlášení (jako UniFi)

Nový kus se připraví před montáží: Lokalita → Nasazení → výchozí konfigurace zvolené role
(switch, AP, switch + AP, switch + CAPsMAN, firewall). Dvě cesty:

- **Netinstall** `-s mtc-default-ROLE.rsc` – vlastní výchozí konfigurace, platí i po resetu tlačítkem;
- **běžící kus**: one-liner stáhne skript z `/enroll/<klíč>/default/<role>` a provede
  `reset-configuration no-defaults=yes keep-users=yes run-after-reset=` (soubory do `flash/`, má-li ho zařízení).

| Téma | Implementace |
| --- | --- |
| Výchozí stav | jeden `bridge` se všemi porty, `vlan-filtering=yes`, vše ve VLAN 1 bez tagu, DHCP klient na bridgi, NTP, vypnuté telnet/ftp/www/api, MAC server vypnutý; AP: rádia vypnutá (SSID až z CAPsMANu) |
| Firewall | WAN ether1 (DHCP klient), LAN bridge 192.168.88.1/24 + DHCP server, zónový firewall `fwmatrix`: zóny = interface listy, `mtc-admin` address list pro správu, politika LAN → WAN, uvnitř zóny povoleno, jinak výchozí zákaz; input jen služby (DNS/DHCP/NTP) z vnitřních zón a správa z `mtc-admin`; NAT, IPv6 bez přístupu z WAN. Komentáře `mtc-fw:` (ne `mtc:` – to jsou pravidla tunelu) |
| Ohlášení | scheduler `mtc-enroll` každou minutu `GET /enroll/<klíč lokality>?role=…` → adopce krok 1 s rolí → zařízení čeká na schválení (ruční); po instalaci check-inu se scheduler sám odstraní |
| Klíč lokality | `site_policy` module `enroll`: hash (vyhledání) + šifrovaná podoba (zobrazení v UI); víceúčelový, rotace zneplatní staré skripty; jen pro tenant_admin |
| Po adopci | značka `mtc-default:<role>` v komentáři bridge → zařízení je řízené hned (`managed_at`), bez převzetí resetem; role z výchozí konfigurace (`device_intent.role`) |
| Sladění | navíc `pvid` bridge (VLAN managementu) a adresa managementu DHCP ↔ statická (nová adresa dřív, než zmizí stará; s automatickým návratem) |
| Výchozí hesla | tabulka `factory_password` (migrace 0015, RLS, checks 23) podle sériového čísla, šifrovaně, import CSV, zobrazení jen tenant_admin a auditované |

Firewall/router je zatím jen výchozí konfigurace; sladění sítí a editor matice zón přijde s řízením routeru (F6).
K ověření v labu: `netinstall-cli -s` (vlastní výchozí konfigurace přežije reset tlačítkem),
`run-after-reset` se skriptem z `flash/` na starších kusech, FastTrack s `hw-offload` na RB2011/hAP ac².

## Balíčky Wi-Fi a postupná aktualizace od konce sítě

- `packages.py` hlídá Wi-Fi ovladač podle desky a architektury: 802.11ax → `wifi-qcom`, 802.11ac Wave2
  na ARM → `wifi-qcom-ac`, mips/starší → jen `wireless` (v řízeném režimu jen jako switch). Alert
  `wifi_package` (AP nebo deska se zřejmou nápravou) a `package_version` (extra balíček s jinou verzí než
  routeros – RouterOS ho vypne). Příkaz `wifi_package` stáhne správný `.npk` pro verzi a architekturu
  zařízení z download.mikrotik.com, naplánuje odinstalaci špatného a po ack restartuje. Role AP má
  překážku s konkrétní nápravou, dokud ovladač nesedí.
- Postupná aktualizace řadí **od konce sítě**: vzdálenost od gateway v grafu sousedů (MNDP/LLDP),
  nejvzdálenější první, gateway poslední; bez topologie podle role. Ručně: výběr a pořadí z UI
  (`order` v POST), server ověří, že jde jen o kandidáty s dostupnou aktualizací.
  `/system package update install` aktualizuje i extra balíčky (wifi-qcom…) na stejnou verzi.

## Režimy nasazení: vzdálená správa a lokální controller

| | Vzdálená správa (`tunnel.provider = "mikrotik"`) | Lokální (`tunnel.provider = "none"`) |
| --- | --- | --- |
| Kde běží | centrální server, zařízení u zákazníků | v síti, kterou spravuje (Debian, Raspberry Pi, VM) |
| Cesta ke správě | SSTP tunel na koncentrátor, controller src-natovaný na `10.200.0.1` | přímo LAN adresa zařízení |
| `device.tunnel_ip` | adresa z tunelového poolu (IPAM) | adresa, ze které se zařízení hlásí (check-in); mění se s DHCP |
| Firewall na zařízení | z `mtc-sstp` jen správa z koncentrátoru, zbytek z tunelu drop | `chain=input src-address=<controller_ip>` accept (REST, ping), nic se nezahazuje |
| `www-ssl`, účet `mtc-ctl` | jen z `10.200.0.1/32` | jen z `controller_ip/32` |
| Syslog | cíl `10.200.0.1`, koncentrátor dst-natuje | cíl `controller_ip` |
| Failover, routy, alarm `tunnel_down` | ano | ne (koncentrátory nejsou) |

Lokální režim (implementováno):
- `config.TunnelConfig.local`; v lokálním režimu nesmí být koncentrátory ani `manage_routes`,
  `build_providers` vrací `[]`, worker kroky tunelů a rout přeskočí sám (žádní poskytovatelé).
- Adresa správy = zdroj check-inu (`services.set_local_address`, audit `device.address`). Adresu,
  kterou už drží jiné zařízení (NAT, souběh DHCP), nepřebírá. Schválení čeká na první check-in.
- Provisioning (`routeros.provision_body` s `local=True`) odebere případný starý `mtc-sstp`
  (přechod ze vzdálené správy), zbytek (certifikát REST, účet, check-in) je stejný jako u tunelu.
- Převzetí resetem potvrzuje ozvání bootstrapu (`tk`) bez podmínky běžícího tunelu.
- UI: `/api/admin/me` vrací `mode`; v lokálním režimu „IP správy“ místo „Tunel“.

### Instalace jedním balíčkem a průvodce (implementováno, `firstrun.py`, `packaging/`)

Balíček `mtcontroller_<verze>_all.deb` (závislosti jen z Debianu 13: python3-starlette, -uvicorn,
-psycopg, -pydantic, -cryptography, postgresql, nginx). `postinst` založí uživatele, databázi a role,
pustí migrace, vygeneruje hlavní klíč a dočasný certifikát a spustí jen **průvodce** (`mtc-setup`,
uživatel `mtcontroller`, přístup jednorázovým kódem z `/etc/mtcontroller/setup-code`, omezení pokusů).
Průvodce: volba režimu (lokální / centrální), adresa controlleru, hostnamy, sítě správy, certifikát,
první superadmin (MFA při přihlášení), firma a lokalita. Privilegované kroky dělá root
`mtc-setup-apply` (spouští ho `.path` jednotka nad `setup/request.json`): požadavek znovu ověří
(`SetupPlan`), zapíše `config.toml`, certifikáty, nginx a přepne služby; průvodce se vypne.

Vlastní CA (`security.device_ca_file`): RSA 2048, klíč jen root v `/etc/ssl/mtc`, veřejná kopie pro
nginx v `/etc/ssl/mtc-public`. Skripty pro zařízení (`routeros.trust_ca_body`) – adopční one-liner,
ohlášení výchozí konfigurace, bootstrap převzetí – CA stáhnou přes HTTP, a pokud otisk SHA-256
nesedí s hodnotou ve skriptu, vše nově importované smažou. Ověřování TLS na zařízení tak zůstává
zapnuté (`yes-without-crl`) i bez veřejné CA.

### Napojení lokálního controlleru na centrální (uplink, návrh)

Cíl: lokální controller (edge) spravuje své zařízení sám a do centrálu vede **jedno odchozí HTTPS
spojení** – žádné tunely na jednotlivá zařízení, žádné otevřené porty u zákazníka.

1. **Spárování**: v centrálu se pro firmu/lokalitu vystaví jednorázový párovací kód. Edge si
   vygeneruje klíč Ed25519 (`cryptography`), pošle veřejný klíč s kódem; centrál uloží
   `edge_controller` (tenant tabulka s RLS) a vrátí svůj veřejný klíč. Dál jsou všechny zprávy
   podepsané (časové razítko + nonce proti přehrání), TLS s ověřením certifikátu centrálu.
2. **Přenos**: worker na edge drží long-poll `POST /api/uplink/sync` (≈25 s): nahoru posílá
   změny (přehled zařízení, alarmy, zdraví, klienti – shrnutí, ne surová data), dolů dostává
   frontu požadavků. Funguje přes NAT/proxy, ze zákazníkovy sítě jen 443 ven.
3. **Vzdálená správa = relé API**: když technik v centrálu otevře lokalitu edge, UI volá stejné
   `/api/admin/...` endpointy; centrál je nezpracuje sám, ale zařadí jako požadavek pro edge.
   Edge je provede proti vlastnímu API jako servisní principal omezený na spárovanou firmu a
   whitelist cest (bez správy uživatelů, systému a uplinku) a vrátí odpověď. Celé UI tak funguje
   vzdáleně bez replikace všech tabulek; přehled a alarmy z bodu 2 jsou v centrálu vidět i při
   výpadku edge.
4. **Bezpečnost a audit**: edge může cloud kdykoli odpojit (zneplatní klíč); každá akce přes relé
   se zapíše na obou stranách (`audit_log` s `via: uplink` a uživatelem z centrálu); tajemství
   zařízení nikdy neopouštějí edge.

## Zálohy a obnova controlleru

`sysbackup.py`, spouští root (`mtc-admin backup`): podle plánu z administrace (`mtc-backup.timer`
běží co 15 minut, `backupplan.py` rozhodne, zda je čas), na žádost z UI
(Systém → Zálohy zapíše `/var/lib/mtcontroller/backup-request`, `mtc-backup.path` spustí službu).

| Co | Jak |
| --- | --- |
| Obsah | `pg_dump -Fc` celé DB (jako `postgres` – RLS je FORCE i pro vlastníka schématu), `config.toml`, `master.key`, hesla koncentrátorů, CA pro zařízení (`ssl/ca.key`, aby jí zařízení věřila i po obnově), certifikáty nginx a jejich druh (`active.json` – vlastní/koupený certifikát přežije obnovu), plán průvodce, `manifest.json` (formát, verze aplikace, verze schématu) |
| Šifrování | heslo záloh → scrypt (2^15, 8, 1) → AES-256-GCM po blocích 1 MiB; číslo bloku a příznak posledního bloku v AAD (zkrácení i přehození se pozná) |
| Heslo | vygeneruje průvodce, `/etc/mtcontroller/backup.key` (0600 root), ukáže se v záchranných údajích a `mtc-admin recovery-kit` |
| Plán | `system_setting` `backup`: zapnuto, čas (místní čas serveru), dny v týdnu, kolik nechat; zmeškaný termín se dožene týž den, po chybě nový pokus nejdřív za hodinu |
| Uložení | `/var/backups/mtcontroller` (0750 root:mtcontroller, soubory 0640 – UI je nabízí ke stažení, jsou šifrované), ponechá se `keep` z plánu |
| Mimo server | `cloudbackup.py`, tabulka `backup_target` (jen provozovatel, RLS): Nextcloud (WebDAV, heslo aplikace, chunked upload v2 nad 10 MiB), Google Drive (OAuth device code, scope `drive.file`, resumable upload), OneDrive (device code, `Files.ReadWrite.AppFolder`, upload session). Víc cílů, každý vlastní `keep` (maže jen své `mtc-*.mtcbak`). Tajemství v SecretBox (kontext `backup_target:<id>`), refresh token Microsoftu rotuje a ukládá se po každém obnovení. Nahrává worker (uživatel mtcontroller, soubory čte přes skupinu) ve vlákně; po chybě odklad 15 min → 6 h, „Odeslat teď“ v UI |
| Kontrola | `doctor`: heslo existuje, poslední záloha, cíle mimo server; worker `sysalerts.py`: záloha starší než plán + 6 h, chyba zálohy, cíl nepřihlášený nebo 2× selhal, plán vypnutý → notifikace cílům `[[notify]]` bez omezení na tenanty (jednou při otevření, jednou při vyřešení) |
| Audit | `system.backup`, `system.backup_failed`, `system.backup_request`, `system.backup_download`, `system.backup_plan`, `system.backup_target_*`, `system.backup_upload(_failed)`, `system.restore` |

Obnova (průvodce „Obnovit ze zálohy“ nebo `mtc-admin restore SOUBOR`): rozšifrovat, ověřit
manifest a obsah tar (jen očekávané cesty), **zkontrolovat verzi**, znovu založit prázdnou DB,
`pg_restore` jako `postgres`, vrátit soubory a pustit migrace.

Verze: manifest nese číslo posledního schématu. Starší záloha → po `pg_restore` doběhnou migrace
(otestováno: záloha bez poslední migrace se obnoví a domigruje). Záloha z novější verze, než zná
instalovaná aplikace, se odmítne dřív, než se sáhne na DB – nejdřív nainstalovat aspoň stejnou
verzi. Konfigurace je zpětně kompatibilní (nové volby mají výchozí hodnoty). Po obnově na jiném
serveru průvodce upozorní, když se IP serveru liší od `controller_ip` v záloze (zařízení se hlásí
na původní adresu).

Jeden controller = jedna složka v cloudu: retence maže nejstarší `mtc-*.mtcbak` ve složce, dva
controllery ve stejné složce by si zálohy mazaly navzájem. Po obnově na nový server se cíle
obnoví z DB a nový server pokračuje do stejné složky – starý server je potřeba vypnout.

Google OAuth aplikace ve stavu „Testing“ má refresh token jen na 7 dní – je nutné ji přepnout do
produkce (scope `drive.file` nevyžaduje ověření Googlem).

### Průvodce prvního spuštění – kroky

Kód → nová instalace / obnova → režim → síť a certifikát → region (země pro Wi-Fi, časová zóna,
NTP → `[site_defaults]`, `regional.py`; časová zóna i pro server) → správce, firma a lokalita →
shrnutí → průběh → **záchranné údaje** (heslo záloh, DB bez hesel – peer přes unix socket, cesty;
stáhnout / vytisknout, potvrdit uložení) → přepnutí na controller. Obnova vynechá režim, region a
správce (vše je v záloze).

## Nástroje portů, hromadné úpravy, LACP/MLAG, Wi-Fi výkon a podvržená AP

Podle srovnání s UniFi, Meraki, Aruba a Omada (dokument „Správa switchů a AP – co převzít“):

- **Živé nástroje** (`porttools.run_tool`, REST v tunelu, audit `device.tool.*`): ping a traceroute ze
  zařízení, Wake-on-LAN (rozhraní = bridge, kde je MAC vidět), test kabelu (`cable-test` s `duration`,
  na starších `once`), blikání LED portu. Restart portu (`port_bounce`) a PoE (`poe_cycle`) jdou frontou
  příkazů – skript doběhne na zařízení celý i na uplinku.
- **PoE hlídač**: RouterOS umí nativně (`/interface ethernet poe power-cycle-ping-enabled/address/timeout`,
  adresa IP nebo MAC – MAC-ping jen z daného portu). Controller navrhne cíl: IP souseda MNDP/LLDP, IP klienta
  na portu, MAC MikroTiku. Výchozí 60 s (RouterOS 5 s je na restart AP krátké).
- **Profily portů** jako UniFi (PoE, native, tagované, edge, hlídač), úprava profilu, **hromadné použití**
  (`porttools.bulk`): jeden plán s návratem na switch; `portcfg.plan_many` skládá členství ve VLAN přes porty.
- **LACP**: bondy jsou součást záměru řízeného switche (viz „Uložit = nasadit“). Generátory plánů pro sledované
  switche (LACP a MLAG dvojice v `bondcfg`) byly v prosinci 2026 odstraněny; `bondcfg` jen vypisuje bondy zařízení
  pro UI.
- **Zámek portu**: `learn=no`, statický bridge host a ACL čipu (Marvell Prestera – CRS3xx/5xx; povolit MAC,
  zbytek zahodit), jinde bridge filtr (jen provoz přes CPU – varování). Komentář `mtc-lock <port>`.
- **Wi-Fi**: `txpower.py` (vyvážený výkon), přepínač 802.11k/v, sken okolí (`rogue.py`, tabulka `wifi_bss`
  s RLS, migrace 0020): own / rogue (cizí BSSID s naším SSID → alert `rogue_ap`) / neighbor; noční sken
  2–5 h podle politiky `rogue_scan: night`.

K ověření v labu: `cable-test` a `blink` přes REST, ACL pravidla zámku na CRS3xx, MLAG na dvou CRS
(7.22+ i 7.16), výstup `/interface/wifi/scan` přes REST (pole `address`, `channel`, `signal`).

## Certifikáty HTTPS (tlscfg)

Instalace nesmí záviset na Let's Encrypt. nginx ukazuje na stálé sloty `/etc/ssl/mtc/admin.{crt,key}`
a `checkin.{crt,key}` (lokální režim jen `admin`); obsah slotů se mění bez úpravy konfigurace nginx.

- **Start:** průvodce, `install.sh` i aktualizace balíčku (`mtc-admin tls bootstrap`) nejdřív naplní
  prázdné sloty certifikátem z CA controlleru (jména + IP controlleru) – nginx naběhne vždy.
  Starší instalace s LE `mtcontroller` se převezme. `device_ca_file` je v konfiguraci vždy: CA
  controlleru zařízení dostanou při adopci a návrat check-inu na ni funguje bez zásahu na zařízení.
- **Let's Encrypt:** `certbot certonly --webroot` (port 80 obsluhuje nginx vždy, i průvodce),
  lineage `mtc-<slot>`. Selhání = varování, zůstane předchozí certifikát. Obnovy přenese do slotu
  deploy hook (`renewal-hooks/deploy/mtcontroller` → `mtc-admin tls-sync`).
- **Vlastní PEM:** kontrola, že klíč patří k certifikátu a platí; jiné jméno jen varování.
- **Návrat:** po každé změně `nginx -t`; při chybě se vrátí předchozí soubory slotů.
- **Oprávnění:** web (superadmin) jen ověří vstup a zapíše `tls-request.json` (0600); provádí root
  `mtc-tls.path` → `mtc-admin tls-apply`, stav do `tls-status.json`, audit `system.tls*`
  (bez klíče). Veřejné kopie certifikátů a `active.json` (druh slotu) jsou v `/etc/ssl/mtc-public`.
- **Zařízení:** check-in ověřují; veřejnou CA jen s RouterOS 7.19+ a vestavěnými CA pro fetch (`/certificate/settings builtin-trust-store`).
  UI proto u check-inu varuje a doporučuje LE jen pro administraci.
- `mtc-admin doctor` hlásí chybějící slot, nepokryté jméno a expiraci < 14 dní.

## Rozhraní jako v UniFi (etapa 1 zjednodušení)

Navigace je vázaná na lokalitu (výběr nahoře v levém panelu) a má pět sekcí:

| Sekce | Obsah |
|---|---|
| Přehled a topologie | dlaždice stavu lokality (proklik s opravou), mapa infrastruktury, topologie, STP |
| Zařízení | tabulka zařízení lokality (čekající bez lokality ve všech); „Porty všech switchů“ |
| Klienti | drátoví i Wi-Fi klienti; panel klienta |
| Nastavení lokality | Sítě (VLAN, DHCP, leases, DHCP snooping) · Wi-Fi (SSID, skupiny AP, pokročilé nastavení rádií sbalené, roaming, rádia) · Profily portů · Systém a nasazení (adopce, NTP, postupná aktualizace, výchozí konfigurace) |
| Aktivita a audit | alerty, změny (plány – žurnál a schvalování), audit |

Pod čarou: Všechny lokality (seznam, hledání klienta v tenantovi), Uživatelé, Systém (superadmin).

- **Žádná podstránka detailu**: klik na zařízení (tabulka, mapa, topologie) otevře panel vpravo se
  záložkami Přehled (porty, připojení, akce, souhrn, sbalené Řízení zařízení s pokročilými moduly a
  Zálohy a historie), Porty (správce portů, provoz, Time Machine), Wi-Fi (jen AP: rádia, SSID,
  skupina) a Diagnostika a logy (bezpečnost a firewall, VLAN a rozhraní, nástroje a test
  rychlosti, logy). Esc panel zavře.
- **Panel klienta** nahradil dialogy: popisek, ikona, logo, **pevná IP na jeden klik** (rezervace
  aktuální adresy na DHCP serveru, který klienta obsluhuje – plán dhcp s automatickým návratem;
  bez práva správce se uloží ke schválení) a Wi-Fi časová osa jako záložka.
- Podzáložky si prohlížeč pamatuje (`prefs.sub`); po změně lokality se otevřená sekce načte znovu.
- Etapa 2 (backend) přinese automatické nasazení změn záměru a řetězec adopce; potom zmizí
  tlačítka „Připravit VLAN lokality“, „Sladit řízená zařízení“ a moduly observe/manage z panelu.

## Sledované a řízené (prosinec 2026)

Po incidentu na core switchích (16. 12. 2026) má projekt dva jasné režimy místo jednoho napůl. Převzít běžící
konfiguraci a slučovat se s ní je nejtěžší varianta a nikdy nebude úplná (MikroTik umí nastavit cokoli, controller
nepochopí všechno) – přesně to core switche odřízlo.

| | Sledované (sítě, které stojí) | Řízené (cesta UniFi) |
| --- | --- | --- |
| Konfigurace | patří správci (WinBox); controller ji jen čte | staví ji controller ze záměru |
| Jak se sem zařízení dostane | adopcí (zřízení přístupu správy) | čistou konfigurací: připravené zařízení („Připravit zařízení“) nebo převzetí (záloha, reset, bootstrap) |
| Plány konfigurace | žádné – `plans.MONITORED` při vytvoření i schválení | sladění, porty, LACP, brána, VPN, Wi-Fi… s commit-confirm |
| Ruční změna na zařízení | je to prostě konfigurace (zálohy a log změn ji zachytí) | drift: nahlásí se, plán s ním zůstane konceptem; „převzít“ jen porty/bondy, jinak ji sladění vrátí |
| Co controller dál dělá | dohled, mapa, časová osa, zálohy (a skripty pro obnovu), log změn, alerty, export syslog/NetFlow, aktualizace firmwaru, restart, restart PoE/portu, LED, test kabelu, WinBox přes controller | všechno |

- Na sledovaném zařízení zůstávají jen operace, ne konfigurace: přístup správy (tunel, API účet, certifikát,
  check-in), exporty pro dohled (syslog, NetFlow), identita, firmware, restart, restart PoE/portu, živé nástroje.
  Vše ostatní se odmítne hláškou „sledované zařízení controller nemění – …“.
- Místo plánu dostane sledované zařízení příkazy k vložení do WinBoxu, kde je controller má připravené:
  bezpečnostní nálezy (`POST …/hardening-fix` s `preview`), scénář více linek brány (náhled).
- Přepínače modulů observe/manage zmizely i s endpointem (`POST …/devices/{id}/modules`); `device_module` zůstává jen jako historie (řízené zařízení má všechny
  spravovatelné moduly `manage`, sledované se nemění nikdy).
- Plány NTP a DHCP snoopingu lokality sledovaná zařízení přeskočí s důvodem; „Připravit VLAN lokality“ a LACP na
  sledovaném switchi zmizely; MLAG (opuštěný v listopadu) je z API pryč.
- Převzetí nikdy neslučuje: řetěz adopce zastaví i vyhovující konfiguraci (`needs_confirm`), plán převzetí potřebuje
  `confirm_ports`, když porty dnes nesou něco jiného, a ručně udělaný bond je překážka, dokud se nepřevezme do záměru.
  Co zařízení má, jde do záměru převzít jen výslovnou volbou (porty a bondy „jak jsou“).
- Otevřené: scénář více linek na řízené bráně je zatím samostatný plán vedle záměru brány (gwcfg); patří do záměru
  brány.

## Uložit = nasadit (etapa 2a)

`autoapply.py`: po uložení sítí lokality, SSID, skupin AP, výjimek zařízení nebo portu řízeného
switche se pro **řízená** zařízení spočítá rozdíl (`switchcfg.reconcile`, CAPsMAN), plán se hned
schválí pod jménem uživatele a zařízení se probudí (kick). Commit-confirm s návratem do 5 minut
platí dál, plány zůstávají jako žurnál (Aktivita → Změny). Odpověď API nese `apply`
(`applying` / `draft` / `blocked` / `ok` po zařízeních); UI ukáže neblokující ukazatel
„Aplikuji změny… → Hotovo“ podle `GET /tenants/{tid}/plans/status?ids=`.

- Ke schválení zůstane plán u uživatele bez práva schvalovat (technik) a u modulů ve
  `security.four_eyes_modules` (výchozí jen `firewall`; kdo přidá `switch`/`capsman`, má čtyři oči i na sítě).
- **Rozdíl podrží plán**: před uložením změny `autoapply.drift` (`takeover.reconcile_changes`) spočítá, co by sladění
  změnilo právě teď. Zařízení, které se od záměru už lišilo (ruční úprava na zařízení, model novější verze controlleru,
  dřívější plán ponechaný jako koncept), dostane plán jako `draft` s rozdíly v `drift` – plán by je nasadil také a
  pojistka hlídá jen to, že se controller na zařízení dostane, ne že provoz uživatelů pořád teče (skutečný případ:
  přidání nepoužité VLAN vrátilo i ruční úpravy portů na core switchích a odřízlo správce, zatímco controller zůstal
  připojený). Zařízení s naším plánem v běhu nebo aplikovaným po poslední inventuře se nepočítá (inventura změnu ještě
  neukazuje). Každý endpoint, který po uložení hned nasazuje, si snímek vezme před uložením (záměr, výjimky zařízení,
  porty, LACP, brána, VPN, spoje, IPsec, DNS záznamy, matice zón, přístup do internetu).
- CAPsMAN se plánuje jen při změně skriptu proti poslednímu nasazenému.
- **Porty řízeného switche**: VLAN část (PVID, tagované, vypnutí) se uloží jako výjimka záměru
  zařízení a sladí; PoE, popis, edge a hlídač jdou plánem portu. Všechny sítě lokality tagovaně
  = `trunk`, bez tagovaných = `access`, jinak nový režim `hybrid` (native VLAN + vybrané tagované).
  Změna, kterou model odmítne (uplink jako access), se neuloží.
- **Porty, jak jsou** (`switchcfg.ports_as_is`): port bez souseda, výjimky a bondu by dostal výchozí nastavení lokality
  (access) – server s VLANy (Hyper-V SET, ESXi, Proxmox) se přes LLDP/MNDP neohlásí, a přesně to 16. 12. 2026 odřízlo
  virtuály. Na bridgi, který už má zapnuté VLAN filtrování, se dnešní stav takového portu odvodí (vypnutý → `off`, jen
  bez tagu → `access`, bez tagu + tagované → `hybrid`, jen tagované → `hybrid` s `"native": false` = přesně tyto VLAN
  tagovaně, netagované rámce se zahodí; trunk by přidal další VLAN a při nativní správě dal VLAN správy bez tagu).
  Vypíše je dialog řízení (i náhled převzetí) a operátor převezme vybrané do záměru zařízení (`GET/POST
  …/devices/{id}/ports-as-is`, audit `device.intent_as_is`, nic se nenasazuje – záměr jen začne odpovídat zařízení).
  Převzetí samo nic nepřebírá: s takovými porty potřebuje `confirm_ports` (dialog je vyjmenuje). Takto převzatý port
  novou síť lokality sám nedostane.
- **Bondy se nikdy nepřejmenovávají ani nerozebírají**: u řízeného zařízení ručně udělaný bond (komentář jiný než
  `mtc`) zůstane, jak je, jeho členy nejsou porty bridge v modelu a náhled na to upozorní. Při převzetí (čistá
  konfigurace, `build(clean=True)`) by takový bond zanikl – překážka, dokud se nepřevezme do záměru, jak je
  (`switchcfg.bonds_as_is`, včetně `"native": false` pro bond serveru jen s tagovanými VLAN), nebo se nezruší ve WinBoxu. Bond záměru se stejnými členy jako bond na zařízení
  pod jiným jménem si ponechá jméno ze zařízení; existující bond se převezme do řízení jen nastavením komentáře `mtc`
  (odebrání + nový bond shodí linku – 16. 12. 2026 `bond1` → `bond-mtc1`).
- Řízené zařízení má spravovatelné moduly vždy `manage`; přepínače observe/manage zmizely (sledované zařízení se jen
  čte, viz „Sledované a řízené“).

### Odmítnutá adopce z jednořádkového příkazu (prosinec 2026)

`/adopt/{token}` a `/adopt/{token}/register` při odmítnutí (neplatný nebo použitý token, zařízení už ve správě,
RouterOS v6, neplatná identita) vracejí **200** se skriptem `:error "mtc: …"`. RouterOS `/tool fetch` při 4xx skončí
jen „Status 400, Bad Request“ a soubor neuloží, takže technik důvod neviděl. Odmítnutí „už ve správě“ se zapisuje
do auditu (`device.register_rejected`, s `device_id`, je-li zařízení ve stejném zákazníkovi) a dialog Přidat zařízení
ho ukáže přes `GET …/adoption-rejections?since=` místo nekonečného „Čekám na zařízení“.

## Adopce na jeden krok (etapa 2b)

Dialog adopce má jméno, roli (**Switch** / **AP + switch** / **Jen sledovat** – výchozí podle modelu:
cAP/wAP/hAP… → AP + switch, když lokalita má sítě; CCR/RB5009/hEX… → jen sledovat) a skupinu AP.
`POST …/devices/{id}/approve` s `mode` spustí řetězec v `device.adopt_flow` (migrace 0023), který
posouvá worker (`adoptflow.run_all`, krok `adopt`):

`provision` → `inventory` (čerstvá po schválení) → `wifi_pkg` (AP se špatným ovladačem: `wifi_package`,
restart, nová inventura) → `takeover` → `takeover_wait` → `wifi` → `done`.

- **factory / simple** → převzetí načisto bez ptaní (plán `takeover`, záloha, reset, návrat ze zálohy
  při výpadku), schválené pod uživatelem, který adopci schválil.
- **conforming** (VLAN na jednom bridgi `bridge`) → `needs_confirm` jako custom (od prosince 2026 se žádné zařízení
  nestane řízeným bez resetu; zpráva spočítá porty, které dnes nesou něco jiného).
- **custom** → `needs_confirm`: u zařízení banner „Přepsat načisto“ / „Ponechat ke sledování“
  (`POST …/devices/{id}/adopt` s `action` overwrite / monitor / retry).
- Čekání s vysvětlením v `msg` (lokalita bez sítí, AP bez řízeného switche s CAPsMANem) se zkouší znovu;
  CAPsMAN lokality se vybere sám (první řízený switch s nejvíc porty), když ho lokalita nemá a má SSID.
- Krok `wifi` nasadí Wi-Fi lokality (autoapply), takže nové AP vysílá bez dalšího klikání.
- Sledované zařízení jde převzít stejným řetězcem (`action: manage`, tlačítka „Řídit jako switch /
  AP + switch“ v Přehledu). Bez práva schvalovat zůstane plán převzetí ke schválení.

## Čas a DNS řízených zařízení (etapa 3a)

- Controller je NTP server (chrony z Debianu, závislost balíčku). `mtc-admin netsvc-apply` (root,
  `mtc-netsvc.path` na žádost z UI, postinst, průvodce) zapíše `/etc/chrony/sources.d/mtcontroller.sources`
  (zdroje času controlleru ze Systém → Čas a DNS, výchozí regionální) a `/etc/chrony/conf.d/mtcontroller.conf`
  (`allow`: lokální režim privátní sítě, vzdálený tunelový pool) a vypne výchozí `pool` v chrony.conf
  (originál `chrony.conf.mtc-orig`). Stav pro UI `netsvc-status.json`; `mtc-admin doctor` hlásí chybějící konfiguraci.
- Řízené switche a AP mají NTP vždy `tunnel.controller_ip` a DNS z administrace (prázdné = z DHCP).
  Model nese `ntp_ctl` a `dns_servers`; převzetí je nastaví, sladění je drží (s návratem) a otisk
  sladění zahrnuje NTP i DNS. NTP politika lokality platí jen pro sledovaná zařízení s modulem NTP.
- Nastavení v `system_setting` (klíč `netsvc`, jen provozovatel), změna se audituje (`system.netsvc`).

## Izolace řízených zařízení a balíčky přes controller (etapa 3b, 3c)

- **Izolace (jen lokální režim)**: řízené switche a AP mají v `chain=output` pravidla `mtc isolate` –
  vlastní provoz zařízení jen na lokální/broadcast/multicast adresy, privátní sítě (RFC 1918, 100.64/10,
  169.254/16), controller a DNS z administrace; zbytek drop (IPv6: jen link-local, multicast, ULA).
  Provoz klientů přes bridge chain output neprochází. Převzetí pravidla nasadí, sladění je drží.
  Ve vzdáleném režimu se neizoluje (zařízení potřebují internet k SSTP koncentrátoru).
- **Výjimka** „Povolit přístup do internetu“ (`device_intent.internet`, migrace 0024,
  `PUT …/devices/{id}/internet`, správce, audit `device.internet`) pravidla odebere sladěním.
- **Balíčky přes controller** (`pkgmirror.py`): pro izolovaná zařízení stahuje worker (krok `pkgmirror`)
  balíčky z download.mikrotik.com do `<data_dir>/pkg` (staré po 45 dnech pryč), zařízení je bere z
  `/api/checkin/pkg/<soubor>` s klíčem check-inu. Příkaz `upgrade` / `wifi_package` čeká ve frontě,
  dokud balíčky nejsou u controlleru. Aktualizace = stažení všech zapnutých balíčků a restart.
  Dostupnou verzi kanálu zjišťuje controller (upgrade.mikrotik.com `NEWESTa7.<kanál>`, každých 6 h) a doplní
  ji do inventury izolovaného zařízení; zbytek (schválení verze, postupná aktualizace) funguje beze změny.
  x86/CHR zatím jen s výjimkou.

## Úklid rozhraní, snazší adopce, design (etapa 4)

- **Přidat zařízení** (tlačítko v Zařízeních, první kroky prázdné lokality): jeden dialog – vygeneruje příkaz,
  čeká na ohlášení a nabídne rovnou adopci. Pod seznamem zařízení „Nalezeno v síti“: nespravované MikroTiky,
  které řízená zařízení vidí jako sousedy (MNDP, `platform`).
- **Automatická adopce** (`site.auto_adopt`, migrace 0025, výchozí vypnuto, `PUT …/sites/{id}/auto-adopt`, správce,
  audit): zařízení ohlášené do lokality se schválí samo s rolí podle modelu (`adoptflow.suggest_target`). Řetězec má
  příznak `auto` – bez ptaní převezme jen tovární konfiguraci, jednoduchou, vyhovující i vlastní zastaví na
  rozhodnutí člověka.
- **Úklid**: zakládání tenanta ve Všech lokalitách; upozornění a novinky verze v panelu zařízení sbalené do jednoho
  řádku; souhrn bez duplicit; převzetí do řízení se nenabízí u bran; stavy a role česky; „Nasadit“ u DHCP snoopingu
  a NTP sledovaných zařízení plány rovnou schválí (technikovi zůstanou ke schválení); bridge + DHCP snooping,
  NTP sledovaných a příprava před montáží (výchozí konfigurace, Netinstall) jsou sbalené jako pokročilé.
- **Design**: písmo 12 / 14 / 16 / 20 px (základ 14; drobné popisky jen v grafice), výchozí tlačítko neutrální a
  plné jen hlavní (`.primary`, odeslání formuláře), navigace s ikonami, první kroky v prázdné lokalitě.

## LACP na řízených zařízeních a optimalizace kanálů (etapa 5)

- **LACP v záměru zařízení** (`device_intent.bonds`, migrace 0026): `[{name, ports, mode trunk|access|hybrid, vlan,
  tagged, lacp_rate, hash}]`. Členy jsou libovolné porty (nemusí sousedit), 2–8, každý nejvýš v jednom bondu; člen
  nemá vlastní výjimku portu. `switchcfg.build` členy vyjme z portů bridge a přidá bond jako jeden port (položka
  s klíčem `bond`); bond s uplinkem je vždy trunk a `trusted`. `mgmt_path` pozná uplink i přes bond (první člen).
- **Sladění** (`switchcfg.reconcile`): bondy controlleru (komentář `mtc`) vznikají a mizí před VLAN tabulkou –
  nové členy z bridge ven → `bonding add` → VLAN tabulka → port bondu do bridge; zrušení opačně. Návrat má pevné
  pořadí: ostatní kroky pozpátku, obnova zrušených bondů, VLAN tabulka, zrušení nových bondů a členy zpět do bridge.
  Převzetí načisto (`config_body`) bond vytvoří před jeho portem.
- **API**: `POST …/devices/{id}/bonds` u řízeného zařízení zapíše bond do záměru (`autoapply.bond`, audit
  `device.intent`) a rovnou sladí; VLAN bondu se bere z prvního portu, profilu nebo ručně a dál se mění editorem
  portu (jde do záznamu bondu). Sledované zařízení plán LACP nemá (jen se čte).
- **Optimalizace kanálů** (`rfopt.py`): každý sken AP (`rogue.store`) uloží, co AP slyší, do `site_policy`
  modul `wifi_scan` (nejvýš 80 sítí na AP, platnost 7 dní). `rfopt.plan` počítá rušení kanálu = cizí sítě vážené
  signálem a překryvem + vlastní AP, která se slyší (dvojice bez měření se počítá odhadem). Hledá kanál a v 5 GHz
  i šířku s nejmenším rušením (zúžení má cenu, strop šířky se zkouší pro celé pásmo), stávající kanál má přednost,
  není-li znatelně horší. Volitelně sníží výkon rádia, které na stejném kanálu slyší vlastní AP silněji než
  −70 dBm (1 dB za 3 dB, nejvýš 6 dB, ne když jsou klienti daleko).
- **Nasazení**: `GET/POST …/sites/{id}/wifi/optimize` (náhled / připnutí / `action: reset`). Připnutí
  (`site_policy` modul `wifi_rf`, audit `wifi.optimize`) má v `wificfg.manager` přednost před `channels.plan`
  a `txpower.plan`, dokud vyhovuje politice (šířka, DFS); nasazuje se přes CAPsMAN jako každá změna Wi-Fi.
  UI: Nastavení → Wi-Fi → „Optimalizovat kanály“ (měření AP po jednom, náhled před/po, nasazení).

## Bezpečnější změny a vzhled (etapa 6)

- **Předpověď odříznutí** (`portcfg.lockout_risk`): změna portu sledovaného zařízení se před vytvořením plánu
  porovná s cestou ke správě (`switchcfg.mgmt_path` – uplink a zda je správa na něm tagovaná). Vypnutí uplinku,
  změna jeho PVID u netagované správy, PVID = VLAN správy a odebrání VLAN správy z uplinku se odmítnou
  (`LockoutError`); správce je může vynutit (`desired.force`), commit-confirm zůstává pojistkou. U řízených
  zařízení totéž hlídají překážky modelu (`switchcfg.build`).
- **Kanárek při postupné aktualizaci** (`upgrades`): první zařízení úlohy má `canary` minut (API výchozí 10).
  Po úspěšné aktualizaci přejde do stavu `soak`; když během sledování vypadne, hlásí jinou verzi, přestane se
  hlásit nebo se u něj otevře kritický alert, úloha se zastaví a zbytek lokality zůstane beze změny.
- **Servisní okna** (`maintenance.py`, `site_policy` modul `maintenance`): během okna `notify.deliver` neposílá
  nové alerty z lokality; co po skončení trvá, odejde, co mezitím vzniklo i zaniklo, neodejde vůbec. Za okno se
  počítá i běžící postupná aktualizace. API `GET/POST …/sites/{id}/maintenance`, `DELETE …/maintenance/{id}`,
  audit `site.maintenance_add/_end`. UI: Aktivita → Alerty → „Servisní okno…“.
- **Vzhled podle UniFi Network**: úzká ikonová lišta (76 px, popisek pod ikonou, celý název v tooltipu), výběr
  lokality v horní liště vedle tenanta, dlaždice přehledu se stavovou tečkou, klidnější hlavičky tabulek, modrá
  `#006fff`. Vše jako blok na konci `style.css` (původní pravidla zůstávají pod ním).

## Klienti v čase, topologie jako strom, QR pro MFA (etapa 7)

- **Relace klientů** (`client_session`, migrace 0027): worker při `clients.record` (co 5 min) přítomným klientům
  otevře / potvrdí relaci (`seen_at`) a ostatním ji ukončí. Relace nepotvrzená déle než 20 min (worker stál,
  lokalita offline) končí posledním potvrzením. Retence 90 dní spolu s historií klientů.
- **Posun v čase**: `clients.timeline` (počty celkem / Wi-Fi po 5 min až 4 h podle období) a `clients.at`
  (kdo byl připojený v daný okamžik). API `GET …/sites/{id}/clients/timeline?hours=` a `…/clients?at=ISO`.
  UI Klienti: graf s posuvníkem (24 h / 7 dní / 30 dní), přepínač Vše / Wi-Fi / Kabel, hledání, filtr sítě
  (VLAN, SSID) a zařízení, sloupec Připojení a síla signálu.
- **Topologie**: strom zleva doprava (kostra BFS od řízeného zařízení s nejvíc spoji). Každý list má vlastní
  řádek, popisek je v rámečku, porty spoje nad vodorovným úsekem u potomka; spoje mimo kostru čárkovaným
  obloukem, nespojené části pod sebou. Plátno má pevné rozměry a posouvá se, neškáluje.
- **QR pro MFA** (`qr.py`): vlastní kodér QR (bajtový režim, úroveň M, verze 1–10, výběr masky) bez závislostí;
  `auth` vrací k otpauth URI matici `qr`, UI ji vykreslí jako SVG. Ruční klíč zůstává jako záloha.

## RouterBOOT s RouterOS, automatické a naplánované aktualizace (etapa 8)

- **RouterBOOT hned po RouterOS** (`services._firmware_follow`): když zařízení po aktualizaci vyžádané
  controllerem (příkaz `upgrade` hotový v posledních 6 h) ohlásí v check-inu novou verzi, zařadí se mu příkaz
  `firmware`. Ten si na zařízení sám ověří `current-firmware` ≠ `upgrade-firmware` a jen tehdy restartuje –
  není potřeba čekat na inventuru. Ruční aktualizace mimo controller se nedotahuje (žádný nečekaný restart).
- **Postupná úloha** (`upgrades`): krok RouterOS je hotový až po doběhnutí navazujícího `firmware` a check-inu
  aspoň 75 s po jeho potvrzení (příkaz potvrzuje před restartem). Kandidáti zahrnují i zařízení s aktuálním
  RouterOS a starším RouterBOOT – krok `kind: firmware` pošle jen příkaz `firmware`.
- **Automatika a plánování** (`autoupdate.py`, `site_policy` modul `autoupdate`): v okně (dny + čas, místní čas
  serveru) worker spustí postupnou úlohu pro zařízení, jejichž verze je nabízená aspoň `delay_days` dní
  (`seen` = kdy byla verze poprvé viděna), nejvýš jednou za 20 h. `scheduled {at, order}` = jednorázový start,
  volitelně jen vybraná zařízení; termín opožděný o víc než 6 h propadá. API `PUT …/sites/{id}/autoupdate`,
  stav v `GET …/upgrade` (`auto`), audit `site.autoupdate`, `site.autoupdate_run`.

## Incidenty – výpadky sloučené podle topologie

Když spadne switch, přestane se hlásit i vše za ním. Místo upozornění za každé zařízení vznikne jeden incident
(`incidents.py`, tabulka `incident`, migrace 0059):

- **Vstup**: otevřená upozornění `offline` jedné lokality a strom mapy (`infra.site_infra` s pamětí zapojení –
  nedostupné zařízení drží poslední známé místo).
- **Příčina** = nedostupné zařízení nejblíž k bráně (rodič je dostupný nebo žádný není); **následky** = nedostupná
  zařízení pod ním (`plan`). Incident vzniká od dvou zařízení, osamocený výpadek zůstává upozorněním.
- **Proč** (`cause_of`): kořen mapy → `gateway` (internet, napájení, brána); jinak port rodiče směrem k příčině
  z jeho inventury čtené **po** začátku výpadku: bez linky → `link_down` (kabel, modul, napájení), s linkou →
  `no_response` (zamrznutí, konfigurace, síť správy); bez čerstvých dat nebo za nespravovaným prvkem → `unknown`
  a upřesní se při dalším běhu.
- **Běh**: krok workeru `incidents` hned po `alerts`, před `notify`. Upozornění dostanou `incident_id` a
  `incident_role` (`root` / `effect`); `incident_quiet` značí, že jejich vlastní notifikaci nahradil incident.
  Když příčina pomine nebo zbude jediné zařízení, incident se uzavře (`resolution`: jak dlouho trval a co se
  nevrátilo) a zbylá otevřená upozornění se uvolní – ohlásí se zvlášť nebo vstoupí do nového incidentu.
- **Notifikace** (`notify.deliver`): jedna zpráva na začátku, jedna na konci, volitelně připomenutí. Aby v první
  zprávě už byla příčina i následky, čeká se s výpadky `wait_s` sekund (i s osamoceným); výpadek, který skončí
  dřív, se neposílá. Ztlumení upozornění příčiny a servisní okno lokality platí i pro incident.
- **Nastavení lokality** `site.incident_conf` (`merge`, `wait_s` 0–600, `effects` = následky i zvlášť,
  `remind_h` 0–48), API `GET/PUT …/sites/{id}/incident-conf`; `GET …/incidents[?all=1]`,
  `POST …/incidents/{id}/ack` (potvrdí i členy, audit `incident.ack`).
- **Rozhraní**: Aktivita → Alerty – karta incidentu (příčina, strom zasažených, časová osa), přepínač
  Incidenty / Jednotlivě, vyřešené za 7 dní, nastavení slučování. Zvonek počítá incident jako jednu věc.
- **Zatím ne**: jiné druhy příčin (smyčka, STP, WAN bez výpadku brány), zvýraznění na mapě, „kdo to řeší“.

## Překlady rozhraní (etapa 9)

- **Zdrojový jazyk je čeština** a český text je zároveň klíč (jako gettext). V JS jdou texty přes `__("…")`
  a tag `` __`… ${x}` `` (klíč má místo hodnot `{0}`, `{1}`); statické HTML se překládá při načtení po
  textových uzlech a atributech `title` / `placeholder` / `aria-label` / `alt`.
- **Zavaděč** `static/i18n.js`: jazyk z `localStorage mtc-lang`, jinak podle prohlížeče (cs/sk → čeština, jinak
  angličtina). Pro jiný jazyk než češtinu stáhne `/i18n/<kód>.json`, přeloží DOM a teprve pak spustí `app.js`
  (`window.MTC_DICT`, `MTC_LOCALE` pro formát dat). Chybějící slovník nebo text → čeština.
- **Slovníky**: `src/mtcontroller/i18n/<kód>.json` (`language`, `code`, `locale`, `strings`), `template.json` je
  prázdná šablona. Vlastní a upravené slovníky v `<data_dir>/i18n/` mají přednost text po textu a přežijí
  upgrade. `GET /i18n/index.json` (seznam jazyků) a `/i18n/<kód>.json` jsou veřejné – potřebuje je i přihlášení.
- **Nástroje**: `tools/i18n.py template | check <kód> | sync <kód>`; test `test_i18n.py` hlídá úplnost
  angličtiny, shodu zástupných znaků a mezer na krajích. `tools/i18n_wrap.py` je jednorázový převod starého kódu.
- **Texty ze serveru** (chyby API, alerty, nálezy kontrol, kroky plánů): server zůstává česky – čeština je
  zdrojový jazyk i tam a do notifikací, auditu a logu jde beze změny. Překládá je prohlížeč stejným slovníkem:
  `tools/i18n_py.py` vytáhne šablony z Pythonu (AST; f-řetězec → `{0}`, `{1}`…, spojení přes `+` jako jeden
  text, větve podmínek zvlášť; bere texty s diakritikou a argumenty výjimek, vynechává dokumentační řetězce,
  SQL, logování, audit, `cli.py`, `migrate.py`, komentáře generovaných souborů) a `tools/i18n.py` je přidá ke
  klíčům z JS a HTML. V `app.js` je `trServer(text)`: přesná shoda → šablona s hodnotami (hodnoty se
  překládají také, jedno slovo s velkým písmenem se bere jako jméno od uživatele a nechává se) → po částech
  oddělených `; `, `: `, ` · `, ` – `. `api()` jím překládá `detail` chyby a v odpovědích jen pole z `TR_KEYS`
  (`message`, `text`, `summary`, `fix`, `warnings`, `reason`…), nikdy `name`, `note`, `label` ani jiná data
  zadaná uživatelem. Šablona skoro bez pevného textu („na {0}“) nesmí spolknout nepřeloženou větu. Test
  `tests/ui/trtest.js` (z `test_ui.py`) to hlídá nad skutečným `en.json`.
- **Mimo prohlížeč** (`translate.py`): stejný postup jako `trServer`, jen v Pythonu (test hlídá, že oba dávají
  stejný výsledek). Používají ho notifikace (e-mail, webhook, Talk – jazyk `language` cíle `[[notify]]`, jinak
  `language` v `config.toml`, výchozí `cs`), `mtc-admin recovery-kit` a průvodce instalací. Text bez diakritiky
  se k překladu označí `_T("…")`.
- **Příkazová řádka** (`mtc-admin`): všechny hlášky, přehled `--help` (`cli.COMMANDS`) i nápověda voleb jdou přes
  `cli.tr` – jazyk controlleru `language` z `config.toml`; bez konfiguračního souboru (nebo když nejde přečíst)
  podle locale (`LC_ALL` / `LC_MESSAGES` / `LANG`, jinak angličtina). Texty `SystemExit` se překládají v `cli.main`,
  takže kód dál vyhazuje český klíč. Holé hodnoty (klíče, skripty, jména souborů záloh) se vypisují beze změny.
- **Instalační skripty** (`deploy/install.sh`, `deploy/common.sh`, `postinst` / `postrm` balíčku): `mtc_msg "česky"
  "anglicky"` – česky, když je jazyk controlleru (nebo před první konfigurací locale) čeština, jinak anglicky.
  Jazyk průvodce v tu chvíli ještě není známý, proto mají skripty jen tyhle dva.
- **Logy** (journald) jsou anglicky a nepřekládají se – slouží k hledání a do hlášení chyb.
- **Průvodce instalací** (`setup.html/js`) běží přes stejný zavaděč (`i18n.js`, slovníky na `/setup/i18n/`,
  veřejné bez kódu). Jazyk se volí na první obrazovce (uloží se do `mtc-lang`, takže ho převezme i
  administrace), odpovědi serveru průvodce se překládají podle hlavičky `X-Lang`, zvolený jazyk jde v plánu
  do `config.toml` (`language`, komentáře v něm také) a záchranné údaje se píšou v něm. Výchozí země a časová
  zóna se berou z prohlížeče, ne napevno Česko.
- **Neúplný jazyk**: co slovník nemá, doplní angličtina (ne čeština) – `translate.load_dict` vrací `fallback`
  a `/i18n/index.json` u jazyka `done` (procento vlastních textů), výběr jazyka ho ukazuje. Nejmenší užitečný
  překlad je průvodce instalací: `tools/i18n.py setup <kód>`; test `test_translate.py` hlídá, že ho každý
  slovník v balíčku má celý. V balíčku jsou takhle němčina, polština a španělština (`de`, `pl`, `es` – jen průvodce,
  záchranné údaje a jeho chyby; strojový překlad bez korektury rodilým mluvčím).
- **Audit** se nepřekládá: záznamy jsou kódy akcí nezávislé na jazyce (`device.adopt`, `site.update`…).
- **Zatím nepřeloženo**: texty serveru bez diakritiky mimo výjimky a označení `_T`. Návod pro překladatele:
  `docs/TRANSLATING.md`.

## Řízená brána – gateway mode, krok 1 (etapa 10)

Brána je řízené zařízení jako switch: stejné převzetí (záloha → reset → bootstrap → návrat ze zálohy,
když controller do 12 min nepotvrdí), stejný bridge s VLAN filtrováním, stejné sladění s commit-confirm.
Navíc má model část `gw` (`gwcfg.py`):

- **WAN**: port mimo bridge (zadaný, jinak port dnešní výchozí routy); DHCP / statická adresa / PPPoE,
  volitelně ve VLAN poskytovatele (`wan-vlan`, `pppoe-wan`). Heslo PPPoE je tajemství zařízení
  (`secret_kind` `wan_password`, migrace 0028) – model ani plán ho nenesou, do bootstrapu se doplní až při
  vydání zařízení; v náhledu je maska.
- **Sítě lokality**: každá síť s podsítí dostane na bráně adresu (síť managementu na `bridge`, ostatní na
  `vlan<id>` nad bridgem – bridge je tagovaný člen VLAN), DHCP server `mtc-v<id>` (rozsah a zápůjčka jdou
  přepsat) a DNS (brána sama, nebo DNS sítě). Síť bez podsítě zůstává jen L2.
- **Zóny** podle účelu sítě: mgmt→MGMT, lan→LAN, hoste→GUEST, iot→IOT, kamery→CAM, voip→VOIP, jine→OTHER,
  plus WAN. Výchozí politiky: každá zóna do internetu, MGMT a LAN do všech vnitřních sítí, ostatní mezi sebou
  ne; správa routeru (`mtc-admin`) jen ze sítí MGMT (jinak LAN). Pravidla rendruje `fwmatrix` (komentáře
  `mtc-fw: …`), maškaráda na WAN. Pravidla správy controllerem (`mtc: …`) vznikají až po firewallu a přesunou
  se nad něj.
- **Nastavení brány** je v `site_policy` modul `gateway` (`{device_id, wan, dhcp}`), jedna brána na lokalitu;
  API `GET/PUT …/devices/{id}/gateway`. UI: detail zařízení → záložka Řízení.
- **Sladění** (`gwcfg.reconcile`, voláno ze `switchcfg.reconcile`): přidání/zrušení/změna sítě (rozhraní,
  adresa, DHCP), členství v zónách, nová zóna (služby routeru, provoz uvnitř zóny), politiky mezi zónami
  a seznam `mtc-admin` (sekce inventury `fw_admin`). Zrušené DHCP servery se odebírají dřív, než vzniknou
  nové (na rozhraní smí být jeden). Brána z výchozí konfigurace role firewall (`mtc-lan`, 192.168.88.0/24)
  se sladěním převede na sítě lokality – ale až po uložení nastavení brány; bez něj se nesladí.
- **Zatím neumí**: změnu WAN za provozu (jen při převzetí), úpravu matice zón v UI (krok 2), druhou linku
  (krok 3), port-forwardy, IPv6 prefixy, VPN. Neověřeno na skutečném hardwaru.

Rozhraní: detail zařízení má záložku **Řízení** (obecné údaje, převzetí, výjimky, brána) místo sbaleného
bloku v Přehledu; nastavení lokality má sekce vlevo pod sebou; v záhlaví je rychlé hledání (Ctrl+K) přes
sekce i zařízení.

## Časová osa lokality (etapa 11)

`timeline.py` skládá na jednu osu události, které controller už sbírá (nic nového se neukládá): alerty
(vznik / pominutí), `port_event` (linka, rychlost, PoE, soused, smyčka), `client_session` (připojení /
odpojení klienta), `wifi_event` (roaming, neúspěšné přihlášení), `config_plan` (provedeno / selhalo /
vráceno) a zásahy člověka z auditu (cíl `site:` / `device:` lokality; bez přihlášení a plánů).
API `GET …/sites/{id}/timeline?hours=|minutes=&until=&cats=&device=&mac=` vrací události od nejnovější
(`limit`, výchozí 500, nejvýš 5000) a 48 úseků pro graf (počet + nejhorší závažnost) počítaných ze všech událostí okna.
Když je událostí víc než `limit`, `timeline.thin()` ponechá všechny kritické / varovné a zbytek vybere
rovnoměrně přes celé okno – rušná hodina nesmí vytlačit zbytek dne (posuvné osy načítají celé 24h
úseky s `limit=3000`).

Pro mapu slouží dvě odvozené kategorie: `topo` – změny topologie spočítané z po sobě jdoucích řádků
`infra_snapshot` (zařízení nebo extra uzel se objevil, zmizel nebo je u jiného rodiče/portu; nestálá id `hub-N`
se přeskočí výš po řetězu a označí „přes nespravovaný switch“) plus topologické alerty (`TOPO_ALERTS`: offline,
výpadek linky/ext, PtMP, S2S, smyčka, MAC flap, STP flapping, nespravovaný switch); `ext` – nespravovaní sousedé,
kteří se ve snapshotu objevili nebo zmizeli.

UI: Aktivita → Časová osa (výchozí podzáložka). Graf nad seznamem – klik na sloupec přiblíží úsek;
filtry kategorie, zařízení, klient, hledání v textu; u každé události „okolí ±5 min“ = všechno, co se
dělo kolem, napříč zařízeními a klienty (hledání příčiny). Vstup i z detailu zařízení a klienta
(tlačítko Časová osa). Texty událostí portů a alertů generuje server (zatím jen česky), akce auditu se
zobrazují kódem.

Kategorie `manual`: změny udělané na zařízení ručně (`config_change` se `source = 'outside'`, viz Ruční změny) – kdo,
odkud, shrnutí a první příkazy; `kind` je rozhodnutí nebo `open` (varování, dokud někdo nerozhodne). Co systém
uzavřel jako vlastní práci controlleru (`own`), se vynechává.

**Svislá osa v sekcích lokality** (mapa, porty, provoz – `timeAxis` v `app.js`, maketa 54) má jeden filtr druhů
událostí pro všechny: zařízení a alerty (`alert`, `topo`, `ext`), porty, klienti a Wi-Fi, změny z controlleru
(`change`, `audit`), ruční změny. Vypnutý druh se ze serveru vůbec nežádá (`taxCats`); klienti jsou vypnutí, dokud
je člověk nezapne. „Jen problémy“ nechá varování a výpadky. Volba se pamatuje v prohlížeči (`mtc.taxHide`,
`mtc.taxBad`). Značka nese ikonu druhu své nejzávažnější události a počet událostí, které se do ní slily; najetí
ukáže náhled vedle osy (ikona u každého řádku, příkazy ruční změny), klik ho připne a nabídne „posunout osu sem“
a „co se dělo kolem“. Čas, na který se člověk posune, je společný: další sekce lokality ho převezme, když se
zobrazí (`sync()`), a návrat na teď v jedné vrátí všechny. Osy logů a rozboru klienta si drží vlastní čas a druhy
nemají.

I měřítko je pro všechny osy jedno (`tax.pxh`, px na hodinu, pamatuje se jako `mtc.taxPxh`): kolečko myši nebo − / +
ho mění od 3 px/h (přes týden na obrazovku) po 720 px/h (necelá hodina); popisek mezi tlačítky říká, kolik času se
vejde. Čas pod čárou při změně měřítka zůstává na místě. Shift + kolečko posouvá v čase jako tažení. Dílky se
přizpůsobí (15 minut až den).

**Sousedé, kteří jen problikli** (`porthistory.quiet_neighbors`): seznam sousedů portu, který se změnil a do 30 minut
byl zpět jako předtím, aniž se mezitím změnila linka toho portu, se v časové ose a v historii portu vynechá. Záznamy
discovery (MNDP/LLDP) mezi dvěma inventurami vyprší a vrátí se; na síti s discovery omezeným na jednu VLAN to dělalo
přes tisíc událostí „soused zmizel / přibyl“ denně. Události zůstávají uložené – jen pohledy ty páry přeskočí –
a soused, který je pryč déle nebo se změní spolu s linkou, se ukáže jako dřív.

## Sousedé hlášení na VLAN rozhraní (etapa 12)

Při VLAN filtrování na bridgi přijde MNDP/LLDP přes rozhraní VLAN a RouterOS pak u souseda neuvede port,
ale jméno VLAN rozhraní (`93-bridge`, `vlan10`). Všechna zařízení téže VLAN tak vypadala jako sousedé na
jednom „portu“ – mapa z toho udělala hvězdu nebo „nespravovaný switch“ a popisky nesly jméno VLAN.
`inventory.resolve_neighbor_ports` proto port dohledá: podle MAC souseda v tabulce bridge hostů
(`on-interface`), jinak podle jiného záznamu téhož souseda, a zapíše `<port>,<původní rozhraní>` (tvar,
který RouterOS sám používá – `ether3,bridge`). Běží při sběru inventury i při čtení (`inventory.load`),
takže se opraví i dříve uložená data; duplicitní záznamy téhož souseda na témž portu se sloučí. Soused,
jehož MAC v tabulce hostů není, zůstane, jak byl.

Mapa lokality navíc skládá strom z tabulek MAC adres bridge (FDB, sekce `bridge_hosts`): pro každé
zařízení port, na kterém vidí MAC ostatních spravovaných zařízení (všechny jejich MAC, ne jen tu ze
sousedů). Od brány: uplink zařízení = port, kde vidí bránu; rodič = zařízení, které ho vidí na jiném než
svém uplink portu a má za tím portem nejméně zařízení. Dá správně kaskádu (switch → spoj → switch → AP)
i bez discovery a s neúplnými tabulkami; porty jsou známé na obou koncích spoje. Jméno VLAN rozhraní nebo
bridge se jako port neukáže (port „?“). Bez brány v lokalitě zůstává původní párové porovnání sousedů.

## Místo na disku a pořadí návratu při převzetí (etapa 13)

Na 16MB flash bývá volných 1–3 MB a RouterOS při plném disku zapíše uříznutý soubor bez chyby. Proto:
controller převzetí nepustí, když inventura hlásí méně než 1 MiB volného místa (`switchcfg.space_blocker`);
zařízení si před zálohou ověří 512 KiB a po zapsání zálohy i bootstrapu musí zbýt 64 KiB, jinak oba soubory
smaže a reset se nespustí. Stejná dvojí kontrola je u balíčků stahovaných z controlleru (`pkgmirror`,
velikost balíčků + 256 KiB předem, 64 KiB po stažení). Aktualizace přes `/system package update` se
neblokuje – tam si místo řeší RouterOS sám.

Bootstrap po resetu zakládá `mtc-revert`, `mtc-confirm-tick` a časovač `mtc-confirm` úplně prvními příkazy,
mimo hlavní blok `{ }` a bez lokálních proměnných – dřív než čekání na porty. Zaseknutý, chybný nebo
uříznutý zbytek skriptu tak návrat ze zálohy nezastaví.

## Dostupnost a odchylky od normálu (etapa 14)

`baseline.py`. **Dostupnost** zařízení se počítá z alertů `offline` (vznik–pominutí), okno nejdřív od
adopce; API `GET …/sites/{id}/availability?days=7|30|90` vrací procenta, počet a délku výpadků a hodnotu
pro každý den. UI: Aktivita → Dostupnost (proužek dnů, klik = časová osa zařízení).

**Normál zařízení**: worker (`baseline.sample`) započítává každou čerstvou inventuru do `device_hourly`
(CPU, paměť; migrace 0029, RLS). `baseline.anomalies` porovná poslední dokončenou hodinu se stejnou hodinou
dne za 14 dní (CPU, paměť z `device_hourly`, provoz nejvytíženějšího rozhraní z `interface_hourly`) a při
výrazné odchylce (3 směrodatné odchylky a zároveň absolutní práh) otevře alert `anomaly` (varování, předmět
= `cpu` / `memory` / `traffic` / `traffic_low`). Potřebuje aspoň 5 dní historie; alert sám pomine, jakmile
další hodina vyjde normálně. Hodiny se porovnávají v UTC (stejná hodina dne je stejná i v místním čase,
kromě týdne se změnou času).

## Vzhled 2 – podle UniFi Network (etapa 15, krok 1)

Směr schválený nad maketami: úzký pruh ikon bez popisků (52 px, popisek v `title`), tenké ploché záhlaví,
bílá plocha bez karet a stínů, husté tabulky (řádek 34 px, písmo 13 px), jedna modrá jako akcent, akce jako
modré odkazy. Druhá úroveň navigace je **skrývací levý panel** (`.ux`): nahoře přepínač pohledů sekce, pod
ním hledání a skupiny filtrů, dole odkazy s akcemi; obsah (tabulka) vpravo přes celou výšku. Panel se
skrývá úchytem na své hraně (`.ux-toggle`, volba se pamatuje pro každou sekci). Technicky: karta sekce je
mřížka `[panel | obsah]`, podzáložky (`.pane`) mají `display: contents`, takže jejich `.ux-side` a
`.ux-main` padnou do sloupců mřížky bez změny přepínání podzáložek. Hotovo: kostra, Zařízení (Seznam,
Porty), Klienti. Zbývá: Přehled/Mapa s panelem zařízení, Události, Nastavení, úzký panel detailu.

Krok 2 (boční panely a časová osa u mapy): obecné **skupiny filtrů** (`facetGroups` v `app.js`) –
zaškrtávátka s počty, počty respektují ostatní skupiny, skupinu jde sbalit (pamatuje se), dlouhé seznamy
mají „dalších N…“. Zařízení: typ, správa, k řešení (upozornění / aktualizace / bezpečnostní nález),
RouterOS, model, lokalita; přepínač **Seřadit podle topologie** (rodič, pod ním potomci, odsazení podle
hloubky – z `uplinks`). Klienti: stav, připojeno k, Wi-Fi síť, VLAN, výrobce. **Časová osa vedle mapy**
(`#infra-tl`): události lokality z `timeline` API na svislé ose (nahoře teď, 6 h / 24 h / 7 d), shluknuté
značky podle závažnosti; klik zvýrazní dotčená zařízení v mapě a nabídne „co se dělo kolem“ v Aktivitě.
Osa u mapy žádá jen `cats=topo` (+ `client`, když jsou v mapě klienti, filtrováno přepínači drát / Wi-Fi,
+ `ext`, když jsou zobrazena nespravovaná zařízení) a při změně této sady se načte znovu. Režimy rozložení:
seznam zařízení (záložka ‹) a časovou osu (tlačítko ◷) jde skrýt nezávisle a ⛶ zobrazí mapu přes celou plochu
pod hlavičkou (`.infra.full`; Esc nebo odchod ze sekce ji vrátí).

## Sekce Porty (etapa 15, krok 3)

Samostatná položka levé lišty (`view-ports`, stav `pm` v `app.js`) – přehled portů celé lokality po vzoru
UniFi Ports. Jen čtení; hromadná úprava portů a MLAG zůstávají v Zařízení → Porty všech switchů.

- **Data:** `GET …/sites/{id}/ports` (`porttools.site_ports`) vrací u portu navíc `rate`, `poe_status`, `poe_w`,
  `stp_role`, `sfp`, `peer` (spravovaný soused `{device_id, device, port}` – protější port z `interface-name`
  souseda) a `clients` (drátoví klienti viděni na portu za posledních 20 minut); v odpovědi je i seznam
  `networks` lokality pro jména VLAN.
- **Levý panel:** výběr zařízení (nebo všechny porty), přepínače Schéma portů / Připojená zařízení / VLAN /
  Provoz (ukládají se do `prefs.pm`) a skupiny filtrů (`PM_FACETS`: stav, rychlost linky, PoE, co je připojeno,
  nativní VLAN, STP, profil).
- **Schéma:** dlaždice portů ve dvou řadách (jako na čelním panelu MikroTiku: sudé nahoře, liché dole), SFP zvlášť; barva podle rychlosti linky, značky
  PoE / uplink (STP root port) / bond, nad a pod dlaždicí jméno toho, co je na portu. Porty mimo filtr zešednou,
  klik port vybere (tabulka i graf se zúží na něj).
- **VLAN:** nativní VLAN každého portu a pro každou síť mřížka tagovaná / nativní / není na portu.
- **Provoz:** graf rx/tx za 24 h z `/devices/{id}/traffic` – součet fyzických portů zařízení, nebo vybraný port.

## Zdraví ethernetových portů (etapa 16, krok 1)

Modul `porthealth.py`, tabulka `port_error_hourly` (migrace 0030, RLS, kontrola 20d).

- **Sběr:** inventura čte navíc `rx-packet`/`tx-packet` z `/interface` a sekci `ethernet_stats`
  (`/interface/ethernet` s čítači rx-fcs-error, rx-align-error, rx-fragment, rx-jabber, rx-too-short/long,
  rx-overflow, tx-late-collision, tx-collision, rx/tx-pause…). Sekce je zvlášť od `ethernet`, aby měnící se
  čísla nehýbala otiskem konfigurace; její selhání není chyba inventury. Které čítače čip vede, se liší –
  chybějící se nepočítají a zůstává souhrn rx-error + tx-error (`generic`).
- **Přírůstky:** čítače RouterOS jen rostou, proto `porthealth.record` při uložení inventury odečte předchozí
  stav a rozdíl přičte do hodinového řádku. Pokles čítače (restart) port v tom kroku přeskočí; předchozí stav
  starší než 2 h se nepoužije. Do řádku jde i poslední optický výkon SFP.
- **Hodnocení (`evaluate`):** poměr chyb k rámcům za poslední hodinu. Varování od 20 chyb a 0,01 % rámců,
  vážné od 100 chyb a 1 %; bez počtu rámců absolutně od 100 chyb. Dominantní druh chyby určuje nápovědu
  (FCS = kabel/konektor/rušení, pozdní kolize = duplex, přetečení = přetížení…). Běžné kolize, pause rámce
  a zahozené pakety se evidují, ale chybou nejsou.
- **Alerty:** `port_errors` (nově poměrem a s druhem chyby, dřív absolutně ≥ 100/h z `interface_hourly`)
  a `sfp_power` – přijímaný výkon aspoň o 3 dB pod průměrem předchozích 7 dní (≥ 24 hodinových hodnot).
- **Rozhraní:** `site_ports` vrací u portu `health` `{level ok|note|warning|critical, why[], errors_1h,
  errors_24h, ratio, top, kinds, drops, pause, collision, link_downs, sfp_rx, sfp_usual}`; `why` jsou kódy
  (`errors`, `flap`, `sfp`, `half`, `slow`), texty skládá UI. Sekce Porty: značka na dlaždici, filtr
  Zdraví portu, sloupec Chyby 24 h a detail vybraného portu s průběhem po hodinách
  (`GET …/devices/{id}/port-errors?interface=&hours=`).
- Prahy jsou odhad, na skutečném zařízení zatím neověřeno (ani to, které čítače REST vrací).

## Bezdrátové spoje (etapa 16, krok 2)

Modul `wlink.py`, tabulky `wlink` a `wlink_sample` (migrace 0031, RLS, kontrola 20e), krok workeru `links`.

- **Co je spoj:** registrace bezdrátového klienta, jehož MAC je bezdrátové rozhraní jiného spravovaného
  zařízení téže lokality (`find_links`). Strana A = AP/bridge, B = klient. Spoje se hledají z inventur
  každých 10 minut; zmizelý spoj se nemaže (historie, alert výpadku).
- **Měření po 5 minutách (`measure`):** čerstvý řádek registrace z obou stran (signál, vyjednaná rychlost,
  u starého ovladače SNR a CCQ), šum z monitoru rozhraní A (pokud ho ovladač dává) a z A ping 10× po 200 ms
  na adresu B ve společné síti (`ping_ip`) – ztrátovost a odezva. Nedostupná strana B měření neruší
  (typicky je za spojem); nedostupná strana A = žádné měření (řeší alert offline).
- **Normál a hodnocení:** `usual` = medián za 7 dní (aspoň 36 měření). `deviations` hlásí propad signálu
  ≥ 6 dB, rychlost pod polovinou normálu, ztrátovost ≥ 2 %, růst šumu ≥ 6 dB, rozdíl stran ≥ 10 dB, bez normálu
  signál ≤ −78 dBm; k tomu ≥ 3 přepojení za 24 h. `score` 0–100 a stav ok / degraded / bad / down. Rozhoduje
  průměr posledních 3 měření, o výpadku poslední. Váhy a prahy jsou odhad.
- **Alerty:** `link_down` (kritický) a `link_degraded` (varování, při stavu bad kritický) na zařízení strany A;
  spoj jde ztlumit (`muted`, audit `wlink.mute`).
- **API:** `GET …/sites/{id}/links`, `GET|PUT …/links/{id}?hours=` – průběh nejvýš ~290 bodů (delší období se
  průměruje po úsecích, ztrátovost maximem) a `episodes` = souvislé úseky odchylek.
- **Rozhraní:** Zařízení → Spoje. Seznam se stavem, karta spoje: pásy Provoz (z `/traffic` rozhraní A), Signál,
  Rychlost spoje, Ztrátovost a odezva, CCQ, Šum na společné časové ose; úseky odchylek podbarvené přes
  všechny pásy, čárkovaně normál, najetím hodnoty okamžiku, pod grafem seznam úseků.
- **60 GHz (w60g):** inventura čte `/interface/w60g` a monitor každého rozhraní (`wgig_monitor`); spoj se pozná
  podle `remote-address`. Měření bere z monitoru RSSI, `tx-phy-rate` a `tx-packet-error-rate` (uloženo jako
  kvalita = 100 − chybovost ve sloupcích `ccq_*`, v UI „Kvalita přenosu“). Šum ani doba spojení zde nejsou.
- **Mapa:** čára mezi dvěma zařízeními, mezi nimiž je spoj, je tečkovaná v barvě stavu se značkou ≋; klik
  otevře kartu spoje (`openLink`).
  Stejné značení má záložka Topologie (`drawTopology`); spoj, který sousedé neohlásili, se tam doplní jako
  hrana z naměřených spojů. V mapě mají konce bezdrátového spoje značku ≋ místo čísla portu.
- **Propustnost:** tlačítko na kartě pouští existující test `bwtest` (A → B na `ping_ip`, 10 s, TCP, oba směry)
  a ukazuje poslední výsledek.
- **Zatím chybí:** vytížení kanálu, sken spektra, PtMP u 60 GHz (více stanic na jednom AP). Na skutečném
  zařízení neověřeno – zejména názvy polí monitoru w60g.

## Obnova zálohy na jiný server / jinou verzi (doplněk)

- Manifest zálohy nese navíc `pg_major` a `hosts` (`ui`, `checkin`, `sstp`). Starší zálohy bez nich: verze
  PostgreSQL z hlavičky dumpu (`pg_restore -l`), adresy z `config.toml` v záloze.
- `sysbackup.report` posoudí rozbalenou zálohu: `problems` (obnova nepůjde – novější schéma, novější
  PostgreSQL, chybí DB nebo master.key) a `warnings` (adresy nevedou sem, záloha z jiného serveru).
  `restore` tyto kontroly dělá dřív, než sáhne na databázi; platí i pro obnovu z průvodce.
- `mtc-admin restore SOUBOR --check` = jen zpráva, návratový kód 1 při problému. Obnova přes data dělá
  pojistnou zálohu (`reason = pre-restore`), při jejím selhání nezačne (`--no-safety-backup` ji vynechá).
- Downgrade dat (novější záloha do starší aplikace) se záměrně nedělá.

## Vzhled 2, krok 4: záhlaví a panel detailu podle maket 1 a 2

- **Záhlaví:** značka se jménem, pole „Zákazník“ a „Lokalita“ (popisek uvnitř rámečku, uvnitř zůstává nativní
  `select`), vedle zákazníka nabídka **Správa** (`#tmenu`) s položkami Lokality / Uživatelé / Systém – ty už
  nejsou v levém pruhu (ten je jen pro lokalitu). Tlačítka mají dál id `nav-<klíč>` a staví je `buildNav`.
  Vpravo zvonek s počtem k řešení (stejné číslo jako odznak Aktivity, `setBadge`) a nabídka uživatele (`#umenu`:
  změna hesla, jazyk, odhlášení). Přepínač jazyka je před přihlášením v záhlaví, po přihlášení se přesune do nabídky.
- **Detail zařízení:** panel vpravo je užší (600 px) a seznam vedle něj zůstává vidět a klikací; tlačítko ⤢ ho
  rozšíří (`prefs.detailWide`). Hlavička: jméno, pod ním model · role · stav, akce na vlastním řádku. První dvě
  upozornění jsou rovnou barevné pruhy (`#d-banners`), zbytek zůstává ve sbaleném seznamu. Záložky jsou podtržené.
- Zbývá z maket: přejmenování pojmů v celé aplikaci (tenant → zákazník je zatím jen v záhlaví), rozbalovací
  výběr zákazníka s hledáním, přehled „Připojeno“ v detailu podle makety 2.

## Okno restartu a uplinky jako kotvy (prosinec 2026)

Po aktualizaci se časová osa zaplnila pády portů, událostmi „je připojen jinde“ a alerty a mapa se přeskládala –
přitom se nestalo nic než restart, který si controller sám objednal.

- **Okno restartu** (`restartwin.py`, nic se neukládá – čte se z `device_command`): otevře se odesláním příkazu
  `upgrade`, `firmware`, `reboot` nebo `wifi_package` a trvá 20 / 10 / 8 / 15 minut. Pokrývá zařízení a vše, co v
  ustálené mapě visí pod ním (`infra_state.parent`). Po dobu okna `alerts.reconcile` neotevírá `offline`,
  `tunnel_down`, `rest_unreachable` a `port_flapping` pokrytých zařízení (zařízení, které zůstane dole, dostane alert
  po skončení okna) a časová osa vynechá jejich události portů, změny mapy, alerty mapy, „odcházející“ sousedy a pád
  linky na portu rodiče směrem k restartovanému zařízení. Místo toho je jedna událost `topo/restart` („Aktualizace X
  na 7.y – restart, bez spojení i N zařízení za ním · skryto M souvisejících událostí“). Restart, který si z controlleru
  nikdo neobjednal, okno nemá – ukáže se všechno.
- **Uplinky jsou kotvy** (`infra.learn`, migrace 0074): paměť mapy si drží čítače pádů linky ustáleného uplinku (na
  zařízení i na portu rodiče) z doby posledního potvrzení zapojení. Jiný rodič vyhraje po obvyklých krocích `HOLD` /
  `HOLD_SURE` jen tehdy, když uplink od té doby opravdu spadl (změnil se čítač, port neběží, zařízení není online),
  nebo to nejde poznat (bez čítačů – bezdrátový uplink). Dokud uplink nespadl, je jiný výsledek šum a vyhraje až po
  `HOLD_STEADY` (12 kroků = hodina – pojistka pro špatné první umístění). Čítač, který se změnil, když zapojení ještě
  vypadalo stejně, drží starý základ 30 minut (`downs_at`), protože druhý konec může nového souseda ohlásit až v další
  inventuře.
- Řízené i sledované zařízení zmizí z mapy jen odebráním z lokality; „zmizel“ se nikdy neodvozuje z chybějících dat
  o sousedech.

## Vzhled 3 – jeden klidný systém (prosinec 2026)

Sjednocení celého rozhraní podle screenshotů UniFi (maketa „Vzhled 3“, poslední blok `style.css`). Barva jen tam, kde
nese stav – tečka, číslo, slovo; bílé plochy (přehled na světle šedém podkladu s bílými kartami); nadpisy bez verzálek
v barvě textu; v každé sekci stejná hlavička (`.site-head`: název vlevo, pohledy vpravo – i Zařízení, Porty a Klienti,
v `.ux` hlavička přes oba sloupce nad panelem filtrů). Dlaždice zdraví v přehledu, upozornění v panelu zařízení
(`.dd-banner`, `.d-attn-i`), bannery a matice firewallu jsou neutrální s barevným okrajem, tečkou nebo slovem místo
pastelových ploch; řádek zařízení je na jednom řádku (jméno, sériové číslo, skupiny); úchyt pro skrytí panelu filtrů
je kulaté tlačítko na dělicí čáře. Opraveno cestou: spodní lišta na telefonu byla sloupec a mezi 761 a 820 px stálo
menu nad obsahem.

## Zálohy controlleru: vlastní sekce, stupňovaná retence, Dropbox

- **Sekce:** Správa → Zálohy (`view-backups`, jen provozovatel); karta se přestěhovala ze Systému.
- **Retence (`retention.py`):** `keep` posledních + `weekly` + `monthly`; z období zůstává nejstarší záloha
  (v cloudu se pak nepřepisuje). Čas se bere z názvu souboru, soubory bez času se nemažou. Plán
  (`system_setting.backup`) nese `weekly`/`monthly` pro server, cíle mají sloupce `keep_weekly`/`keep_monthly`
  (migrace 0032). Používá `sysbackup.prune` i `cloudbackup.upload_one`.
- **Dropbox (`cloudbackup.Dropbox`):** OAuth s PKCE bez přesměrování a bez tajemství aplikace –
  `device_start` vrátí odkaz (`paste: true`), správce vloží kód přes akci `code` (`auth_code`). Nahrání
  jedním voláním do 100 MiB, větší relací po 8 MiB (`upload_session/start|append_v2|finish`), výpis
  `list_folder`, mazání `delete_v2`. Ověřeno jen proti napodobenému API.

## Zálohy zařízení (výběr, pravidla zákazníka, verze)

Modul `devbackup.py`, migrace 0033 (`device.backup_enabled`, `backup_error`, `backup_retry_at`, tabulka
`device_backup_policy` s RLS, kontrola 20f). UI: Nastavení → Zálohy zařízení.

- **Výběr:** u každého adoptovaného zařízení (řízeného i jen sledovaného) jde zálohování vypnout.
- **Pravidla (jedna pro zákazníka):** `follow` = termín a retence podle plánu zálohy controlleru,
  `custom` = vlastní interval a retence (posledních N + týdenní + měsíční verze, `retention.select_dated`),
  `only_changes` (výchozí od migrace 0073, zapnuté všem zákazníkům) = nová verze jen při změně konfigurace: stejný
  export jen posune `device.backup_at` (UI ukáže „bez změny od <poslední změna>“, sloupec „Poslední kontrola“) a `prune`
  nejdřív smaže plánované verze stejné jako předchozí – první verze každého stavu, zálohy před změnou a nejnovější
  zůstanou. Jinak výchozí: denně, 365 verzí. `worker.run_backups` bere jen vybraná zařízení starší než hranice zákazníka
  (`devbackup.cutoffs`), po uložení promaže verze (`prune`); chyba se zapíše k zařízení a další pokus je za hodinu.
- **Verze:** `GET …/devices/{id}/backups`; `…/backups/{bid}/diff?against=latest` = co by se změnilo návratem
  k verzi (hesla maskovaná). Stažení exportu zůstává jen pro správce zákazníka a je auditované.
- **Součást zálohy controlleru:** verze jsou šifrovaně v DB, takže jsou v každé záloze controlleru i v cloudu.
- **Obnova (ručně, na místě):** `POST …/backups/{bid}/restore-script` s heslem pro admin vrátí
  `backup.restore_script` – syrový export skončí u první chyby (skutečný případ: `/ip service set www-ssl
  certificate=mtc-rest`, certifikát v exportu nikdy není, takže po resetu se nic za tím řádkem nepoužilo). Skript
  obalí každý příkaz do `:do { } on-error={ }` (počítadlo a řádek logu `obnova: nejde …`), v `/ip service` vynechá
  `certificate=` a nechá www-ssl / api-ssl vypnuté, zahodí zbytky pojistky (mtc-revert, mtc-confirm…), vytvoří bridge bez
  VLAN filtrování a zapne ho až na konci, začíná `:delay 15s` a končí heslem admin (po `no-defaults` admin žádné nemá)
  a `obnova: hotovo, chyb: N`. Postup v dialogu: nahrát, `/system reset-configuration no-defaults=yes skip-backup=yes
  run-after-reset=…`, log, pak **Znovu zřídit správu** (`POST …/devices/{id}/reprovision`, `services.reprovision_device`):
  nové heslo servisního účtu, `state = provisioning`, smazaný připnutý otisk, zrušené čekající příkazy a nedokončené
  plány, ve frontě provisioning – zařízení se ověří svým klíčem check-inu, nahlásí nový certifikát REST a worker ho jako
  obvykle adoptuje; lokalita, role, záměr i řízení zůstanou. Audit `device.backup_restore_script` (bez hesla)
  a `device.reprovision`. Skript obnoví i klíč check-inu zařízení – jen pro stejný kus.
- **Neověřeno na zařízení:** chráněný import po resetu na RouterOS 7.25 (CRS328) a jestli projde každý řádek skutečného
  exportu. Zatím nepostaveno: binární `/system backup` vedle exportu, obnova spouštěná controllerem.

## Poloha klientů za nespravovaným switchem („fantomoví klienti pod AP“)

Problém: AP zapojené přes hloupý switch nebo cizí bezdrátový spoj vidí na svém ethernetu MAC adresy celé sítě
a přes takový úsek neslyší žádného spravovaného souseda (MNDP/LLDP). Dřív se uplink u klientů poznával jen
podle sousedů, takže port AP vyšel jako koncový a drátoví klienti „spadli“ pod AP.

- `clients.port_kinds`: z tabulek MAC adres určí, která spravovaná zařízení jsou za každým portem, a port
  **nahoru** (kudy zařízení vidí bránu; bez označené brány port s nejvíc spravovanými zařízeními).
- `clients.correlate` dělí místa výskytu MAC na `edge` (za portem nic spravovaného), `shared` (za portem je
  i spravované zařízení) a `up`. Klient jde na `edge`; jinak na nejhlubší `shared` port (příznak `shared`);
  port nahoru se použije jen z nouze a s příznakem `uncertain`. Stejná MAC na koncovém portu dvou zařízení =
  `uncertain`. `port_clients` a `unmanaged` říkají, že port sdílí víc klientů / je za ním nespravovaný switch.
- `infra.insert_unmanaged`: kde rodič vede jedním portem ke spravovanému potomkovi a zároveň na něm visí
  drátoví klienti (nebo víc potomků), vloží do mapy uzel `hub` s `guess: true` („nespravovaný switch (odhad)“)
  a potomky i klienty přesune pod něj.
- Důkaz místo dojmu (12/2026): klient se počítá jen s polohou `shared` (rodič ho vidí na portu k potomkovi
  a potomek zároveň na svém portu nahoru) a jen když ji drží `SHARED_RUNS` inventur po sobě (`client.loc`,
  `client.loc_runs`, migrace 0062). Klient, který na portu jen „visí“ (tabulka potomka ho zrovna nemá,
  roaming, stará položka), je za potomkem. Uzel nese `why` (počet klientů-důkazů, počet potomků, port)
  a mapa ho ukáže v popisku. V seznamu nespravovaných switchů se virtuální síťovky jednoho hostitele
  (Hyper-V, VMware, KVM, VirtualBox, Xen, Docker) počítají jako jeden klient.
- Plán – důkazní model topologie: místo vrstvených heuristik jeden graf důkazů. (1) LLDP/CDP/MNDP na fyzickém
  portu, vzájemné = kabel; (2) průchozí množiny z MAC tabulek všech VLAN (port A vede k B, když MAC B jsou na
  A.P a MAC A na B.Q a ostatní zařízení se rozdělí bez překryvu – klasický algoritmus kostry z FDB);
  (3) bond jako jeden logický port; (4) switch mezi zařízeními jen tam, kde se tři a víc konců nedají
  spojit párově; (5) diagnostický export důkazů lokality (s anonymizací) pro ladění na skutečných datech.
- Výjimka – prokázaný kabel (`infra.cable_pairs`): dvě spravovaná zařízení se navzájem vidí v LLDP/MNDP na
  fyzickém portu a nikdo jiný na těch portech vidět není. Hloupý switch by přenesl discovery i dalších zařízení,
  takže tam uzel nevzniká a `correlate` (nápověda `cable` ze `site_hints`) bere klienty „visící“ na takovém portu
  jako nejisté – jsou za potomkem, jen je jeho MAC tabulka zrovna nemá. Seznam nespravovaných switchů je proto nehlásí.
- Nejde zjistit, na kterém portu nespravovaného switche co je, ani kolik jich je za sebou.

## Hlídání nespravovaných switchů a cizích úseků

Navazuje na polohu klientů výše. Tři věci:

- **Bezdrátový spoj mezi spravovanými zařízeními není switch.** `clients.correlate` si z registrací (`wifi_clients`,
  `wireless_clients`) udělá mapu (zařízení, rozhraní) → protistrana. Klient, jehož MAC je vidět jen na takovém
  rozhraní, se zapíše k protistraně s portem `?`, `uncertain` a `via_link` (je někde za vzdálenějším koncem spoje).
  `infra.insert_unmanaged(out, wireless)` na portech z tabulky `wlink` uzel „nespravovaný switch“ nevkládá.
- **Evidence a alert** (`unmanaged.py`, tabulka `unmanaged_port`, migrace 0034). Port je „nespravovaný“, když za ním
  visí aspoň 3 drátoví klienti (2 = telefon s počítačem), nebo klient spolu se spravovaným zařízením. Zapisuje se
  při každé inventuře klientů (`clients.record`). Prvních 24 h od prvního průchodu lokality (`site.unmanaged_scanned_at`)
  se nálezy berou jako výchozí stav (`baseline`) a nehlásí se. Co přibude později a vydrží 10 minut, hlásí alert
  `unmanaged_switch` (warning), dokud to správce neschválí (`approved`, poznámka, audit `site.unmanaged_approve`)
  nebo to nezmizí; neschválený zmizelý nález se po 24 h zapomene. API `GET …/sites/{id}/unmanaged`,
  `PUT …/sites/{id}/unmanaged/{uid}` `{approved, note}`. UI: Zařízení → Spoje, tabulka „Nespravované switche“.
- **Plané nálezy (oprava 3. 12. 2026).** V seznamu byly uplinky (CORE bond1, AP ether1) a porty k přímo
  připojeným spravovaným zařízením („1 klient + spravované zařízení“). Příčina: poloha jen z MAC tabulek jedné
  inventury – switch ne vždy vidí na uplinku MAC brány (CRS s bondem, starší AP), takže uplink nepoznal, a zařízení
  se čtou v různou dobu, takže klient, který downstream už vypršel, „visel“ jen výš. Oprava: `clients.site_hints`
  vezme z mapy lokality (`infra.site_infra` s pamětí) port nahoru každého zařízení, přímá spojení
  {(rodič, port): dítě} a porty s uzlem „nespravovaný switch“. Port nahoru podle mapy je vždy `up`. Klient jen
  na portu k přímo připojenému dítěti, které ho vůbec nevidí, je `uncertain` (je někde za dítětem); když ho dítě
  vidí na svém portu nahoru, je mezi nimi a nález platí. `unmanaged.detect` počítá jen klienty s jistou polohou.
  Staré plané nálezy se přestanou obnovovat a neschválené se po 24 h samy smažou.
- **Hlídaný úsek** (`wlink.watch` / `unwatch`, `wlink.kind = 'foreign'`, `manual`, migrace 0035): úsek mezi dvěma
  spravovanými zařízeními přes něco nespravovaného zakládá správce ručně – tlačítkem „Hlídat pingem“ u portu
  v Zařízení → Nespravované nebo klikem na odhadnutý nespravovaný switch v mapě (`POST …/sites/{id}/links`
  `{a_device, a_iface, b_device}`, zrušení `DELETE …/links/{id}`, audit `wlink.watch` / `wlink.unwatch`). `measure` dělá
  jen ping z A na adresu B ve společné síti; bez takové adresy úsek založit nejde. Hodnocení, graf a alerty jsou
  společné s bezdrátovými spoji. Automatické hledání (`find_foreign`) se nepoužívá: na skutečné síti dělalo
  z obyčejných switchů desítky planých dvojic a falešné výpadky; migrace 0035 takové záznamy maže.
- **Rozdělení v rozhraní**: levý pruh má samostatnou sekci **Spoje** jen pro rádia (Wi-Fi, wireless, 60 GHz);
  nespravované switche a hlídané úseky jsou v Zařízení → Nespravované.

Omezení: počet klientů za portem kolísá (spící zařízení), proto práh 3 a čekání 10 minut; switch, za kterým jsou
jen 1–2 klienti a žádné spravované zařízení, nepoznáme. Ping přes úsek měří i kabeláž a switche po cestě, ne jen
cizí rádio. Na skutečné síti zatím neověřeno.

## Přehrávání stavu na mapě (posun časové osy)

Osu vedle mapy jde chytit kdekoli a táhnout (nebo točit kolečkem): modrá čára zůstává, pod ní se posouvá čas a místo
„TEĎ“ je vidět zvolený okamžik. Po zastavení posunu (180 ms) se zavolá `GET …/sites/{id}/infra-at?at=ISO`
(`timeline.state_at`): zařízení s tehdy otevřeným alertem `offline`, všechny tehdy otevřené alerty a stav měřených
spojů z nejbližšího vzorku `wlink_sample` (do 20 minut zpět). `itlApply` to promítne do dat mapy (stav uzlů, barvy
spojů), nad plátnem je pruh „Stav k …“ s návratem na teď. Topologii, klienty ani vytížení v čase neukládáme –
přehrává se jen stav nad dnešní mapou. Dosah je rozsah osy (6 h / 24 h / 7 dní).

## Cestování v čase na mapě a přeskakování MAC (`timemachine.py`)

Posun časové osy u mapy vrací celou tehdejší mapu, ne jen stavy. `GET …/sites/{id}/infra-at` (`timeline.state_at`)
k dosavadním polím (offline, alerty, stav spojů) přidává `infra` ve tvaru živé mapy, složené ze tří zdrojů:

- `infra_snapshot` (migrace 0037) – strom zařízení, stav zařízení, porty (linka / rychlost) a linky k internetu.
  Krok workeru `snapshots` každých 5 minut sestaví mapu stejnou funkcí jako API (`infra.site_view`) a uloží ji, jen
  když se liší podpis (bez CPU, RAM, PoE a klientů). Platí poslední snímek před zvoleným časem;
- `client_move` – přesuny klientů (zařízení, port, SSID), zapisuje `clients.record` při změně místa. Poloha klienta
  v čase T = poslední přesun před T;
- `client_session` – kdo byl v čase T připojený.

Když z té doby snímek není (před aktualizací), `infra` je null a rozhraní přehraje jen stavy nad dnešní mapou.
Vytížení (CPU, RAM) a signál klientů se v čase neukládají. Retence 30 dní, poslední snímek a poslední poloha klienta
zůstávají vždy.

**Přeskakování MAC** (`timemachine.alerts`): drátový klient s aspoň 4 přesuny za hodinu, který se vrací na stejná
místa (počet míst < počet přesunů), dává alert `mac_flap`; 5 a víc takových klientů najednou v lokalitě je
`loop_suspect` (critical). Wi-Fi roaming a nejisté polohy (port `?`) se nepočítají. Rozlišení je dané intervalem
inventury – smyčku trvající pár sekund to nezachytí.

## Přehled lokality a měření internetu

Levý pruh má **Přehled** a **Mapu** zvlášť (Mapa = dřívější blok Infrastruktura se záložkami Mapa / Topologie / STP).

Přehled (`dash.site_dash`, `GET …/sites/{id}/dash?hours=`) jen čte, co sbírají jiné moduly:

- vlevo souhrn brány (zařízení s rolí `gateway`): počty zařízení, adresa, doba běhu, verze, linky k internetu
  z `infra._wans` (výchozí routy / DHCP klient), data za měsíc z `interface_hourly`, otevřené alerty lokality;
- graf: provoz WAN rozhraní (stávající `…/devices/{id}/traffic`), odezva a ztrátovost z `wan_probe`, dole pruh
  dostupnosti;
- nejvytíženější AP = součet bezdrátových rozhraní zařízení v `interface_hourly`; nejvytíženější klienti = porty,
  na kterých je drátový klient sám (provoz portu = provoz klienta; u Wi-Fi klientů historii provozu nemáme);
- pod dohledem: bezdrátové spoje a hlídané úseky (`wlink`) a porty s chybami (`porthealth.site_health`);
- Wi-Fi: úspěšnost ověření z `wifi_event` (connected vs. auth_fail) a průměrný signál klientů podle AP.

### Přehled podle makety 39 (prosinec 2026)

- **Zdraví lokality** nahoře v pěti dílcích (`dashHealth`): Internet (aktivní linka, dostupnost, nejnižší odezva
  cílů; červená bez aktivní linky nebo pod 95 %, oranžová pod 99 %), Brána (offline = červená, CPU ≥ 90 % =
  oranžová), Switche a Wi-Fi z `roles` (počet a offline zařízení podle role; offline switch červená, offline AP
  oranžová), Klienti (drátoví / Wi-Fi, slabý signál pod −75 dBm, ověření pod 90 % = oranžová). Klik vede do sekce.
- **K řešení** nahradilo řadu dlaždic s počty (`ovItems` nad `OV_TILES`): ukazují se jen skupiny s nenulovým
  počtem, seřazené podle závažnosti, klik otevře stávající proklik s akcemi (`renderDrill`). Bez položek „✓ Vše
  v pořádku“.
- **Zařízení**: řízená / jen sledovaná / offline / cizí (`counts.managed`, `watched`, `foreign` z `ext_device`);
  klik nastaví filtr seznamu zařízení.
- **Internet**: graf jako dřív, pod ním linky brány (klik vybere linku pro graf) a dostupnost s odezvou cílů.
  Volba období (1 h – 30 dní) zůstala – jednotná časová osa je svislá a ke grafu přehledu se nehodí.
- **Wi-Fi zážitek**: `signal_hist` = počet Wi-Fi klientů v pásmech ≥ −50, −50…−60, −60…−67, −67…−75, < −75 dBm
  místo průměru podle AP (průměr schová pár slabých klientů); vedle úspěšnost ověření.
- **Služby** z NetFlow (`services`): top 4 podle `flow.service_name` (port a protokol, ne rozpoznané aplikace),
  zbytek včetně řádku „ostatní“ z toků jako jméno `""`; karta se bez toků nezobrazí.

`wanprobe.py` (tabulka `wan_probe`, migrace 0036, krok workeru `wanprobe`): brána lokality každých 5 minut pingne
1.1.1.1 a 8.8.8.8 (5 paketů přes REST `/ping`). Internet se bere jako dostupný, když odpoví aspoň jeden cíl;
dostupnost = podíl takových měření. Lokalita bez spravované brány se neměří. Retence 30 dní. Rychlost linky
(speed test), toky a aplikace (NetFlow) zatím nejsou.

### Mapa: Topologie a Infrastruktura, porty s časovou osou

- Mapa má vlevo přepínač **Topologie / Infrastruktura** (`mapf.mode`, `localStorage mtc.mapMode`). Infrastruktura =
  jen zařízení, vlevo karty s porty. Topologie = stejný strom i s klienty a vlevo filtry (`renderMapSide`): stav
  zařízení (jen zvýrazní – ostatní zprůhlední), klienti drátoví / Wi-Fi, VLAN, SSID a volba popisků (port u klienta,
  signál a síť u Wi-Fi klientů). Filtruje se v prohlížeči nad daty `…/infra`. Pásmo 2,4 / 5 GHz u klienta
  neukládáme, proto se Wi-Fi nedělí. Dřívější záložka Topologie (tabulka linek ze sousedů) se jmenuje Linky.
- Porty: přepínač Časová osa ukáže vedle schématu události vybraného zařízení (`…/timeline?cats=alert,port,change
  &device=`), klik na událost portu ho vybere ve schématu. Nad schématem jsou upozornění na porty s chybami a na
  porty, za kterými je spravované zařízení offline.

### Nastavení lokality: levé menu, Přehled nastavení a Internet

Nastavení má místo záložek levé menu (`#set-tabs.set-menu`, tlačítka si nechávají id `…-btn`, takže `SUBTABS.settings`
funguje beze změny): Přehled · Wi-Fi · Sítě · Internet · Profily portů · Systém (Zálohy zařízení, Systém a nasazení).

- **Přehled nastavení** (`loadSetOverview`) skládá bloky ze stávajících API: Wi-Fi z `…/wifi` (SSID z rádií v režimu
  AP, počet AP, pásma, klienti), Sítě z `…/networks` (VLAN, podsíť, DHCP server / relay, přidělené a volné adresy),
  Internet z `…/dash` (linky brány, dostupnost a odezva aktivní linky).
- **Internet** (`loadSetInternet`): tabulka linek včetně brány poskytovatele a dat za měsíc a porty brány s tím, co je
  WAN a co vnitřní síť (z `…/ports`). Je to jen přehled – přiřazení portů, přepínání linek podle odezvy a měření
  rychlosti controller nenastavuje.

- **Firewall** (`loadSetFirewall`): zóny (seznamy rozhraní), matice zón a pravidla brány lokality z `firewall.analyze`
  (stejná data jako záložka Firewall v detailu zařízení, bere se `…/devices/{brána}`). Klik na buňku ukáže výjimky
  a rozhodující pravidlo dvojice zón, u pravidel je počet zásahů (packets). Jen čtení.

  Zařazení pravidla do zón (`firewall.Ctx`, `_side`): podle seznamu rozhraní, jednoho rozhraní, adresy (zóna, do jejíž
  podsítě adresa patří; adresa mimo místní podsítě = zóna s linkou k internetu) i seznamu adres (sekce inventury
  `fw_addrlists`, jen nedynamické položky). Shoda je buď úplná (pravidlo pokrývá celou zónu → může rozhodnout), nebo
  částečná (→ výjimka). Výjimky se počítají jen u dvojic, ke kterým se pravidlo váže místem; pravidla s podmínkou
  bez určení místa jsou „obecná“ (`general`) a ukazují se zvlášť. Vypnutá pravidla jsou podbarvená a jdou filtrovat.

  Vyhodnocení (`_kind`, `_cell`), opravy z prosince 2026:
  - **Skoky do vlastních řetězců** se procházejí. Nepodmíněný skok pro celou dvojici zón = pokračuje se v cílovém
    řetězci a po `return` nebo jeho konci za skokem; pravidla v řetězci, kam vede skok vázaný na zónu, se k ní
    vážou také (drop bez podmínek v řetězci „guest“ rozhodne jen pro hosty). Podmíněný skok je výjimka i s pravidly
    uvnitř, která se dvojice týkají. Odpovědi, invalid a obecná pravidla se hledají i v řetězcích, kam vede skok pro
    všechno. Smyčky skoků a hloubka nad 8 se zastaví. Pravidla vlastního řetězce mají `base` (forward / input).
  - Podmíněný skok **bez určení místa** (běžné `jump icmp protocol=icmp`) je obecné pravidlo; do buňky se z jeho
    řetězce počítají jen pravidla, která sama místo určují – jinak by přibyla výjimka do každé buňky matice.
  - **connection-nat-state=dstnat** je podmínka (týká se jen přesměrovaných portů) – „povol dstnat z WAN“ je výjimka,
    ne otevření celé zóny. Negace `!dstnat` u zahození zůstává rozhodující s poznámkou.
  - **Stavy spojení**: pravidlo bez `new` (např. `established,invalid`) se nových spojení netýká; negace
    (`!established,related`) se rozvine na ostatní stavy.
  - **Seznamy rozhraní s include/exclude** se rozvinou na členy.
  - **Zóna s linkou k internetu** se pozná i podle brány zadané jménem rozhraní (PPPoE, LTE, WireGuard); když
    nejde poznat vůbec, bere se seznam pojmenovaný WAN.

Další kroky podle maket 10 a 11 (zatím neuděláno): oznámení po událostech, úpravy firewallu (s plánem a automatickým
vrácením, generátor je v `fwmatrix.py`), VPN server.

## Směr: bezpečnost a brána (rozhodnutí, zatím neimplementováno)

Projekt zůstává nástrojem pro centrální správu MikroTiků. Bezpečnost řešíme tím, co centrální správa umí nejlépe –
hlídáním, že jsou zařízení nastavená bezpečně – a ne vlastním IDS/IPS.

Co neděláme a proč:

- **Zrcadlení provozu z MikroTiku do IDS na controlleru.** Kopie provozu nic nezastaví (jen dodatečný blok adresy),
  celý provoz nejde posílat přes internet a senzor v každé lokalitě je další stroj na údržbu.
- **Řízení OPNsense z controlleru.** Byl by to druhý ovladač brány (firewall, NAT, VPN, DHCP, převzetí dvakrát).
  Vrátíme se k tomu, až o to bude zájem.

Lokalita má **typ brány**:

1. **MikroTik** (dosavadní stav) – controller bránu čte a postupně řídí.
2. **Externí firewall** – před MikroTiky stojí cizí bezpečnostní brána (IPS, HA si řeší sama). Controller ji neřídí.
   Síť za ní spravuje dál; role `gateway` v lokalitě pak nemusí existovat a části, které s ní počítají (Přehled,
   Internet, Firewall, měření internetu), to musí unést.
3. **OPNsense jen pro čtení** – externí firewall, ze kterého přes jeho REST API (klíč + tajemství v `SecretBox`)
   čteme rozhraní, VLAN, adresy, DHCP a stav linek. Nic na něj nezapisujeme.

Sladění sítí s externí bránou (typ 2 ručně, typ 3 automaticky):

- **Controller → brána:** když v controlleru vznikne nebo se změní síť (VLAN ID, podsíť, DHCP), kterou má obsluhovat
  brána, ukáže se úkol „nastav na bráně“ s přesnými hodnotami. U OPNsense se úkol sám uzavře, jakmile ji tam
  controller při čtení najde; rozdíl (jiná podsíť, chybějící VLAN) je upozornění.
- **Brána → controller:** síť, která na OPNsense je a v controlleru ne, se nabídne k převzetí – po potvrzení se
  VLAN roznese na MikroTiky stejnou cestou jako síť založená v controlleru.

Bezpečnost na straně MikroTiku (pořadí práce):

1. **Kontrola zabezpečení** – jen čtení z inventury: služby dostupné z WAN, účty a výchozí hesla, verze RouterOS,
   nešifrované služby, chybějící zálohy; skóre zařízení a lokality s návodem k opravě.
2. Přehled zastaralých verzí (aktualizace už máme), změny konfigurace provedené mimo controller.
3. Odesílání událostí a auditu na syslog (SIEM).
4. Ochrana přímo na bráně MikroTik: seznamy škodlivých adres a zemí jako address-listy, filtrování DNS, NetFlow
   pro přehled provozu. Sahá na bránu → jen s testovacím zařízením.

## Kontrola zabezpečení lokality (`seccheck.py`)

Nastavení → Zabezpečení (`loadSetSecurity`, `GET …/sites/{id}/security`). Jen čtení – nic nového se ze zařízení
neměří, skládají se nálezy z toho, co controller už má:

- audit nastavení zařízení (`hardening.py`, sekce inventury `hardening`) – nově i UPnP, SMB a nastavení SSH
  (sekce `upnp`, `smb`, `ssh`; zařízení bez těchto menu sekci prostě nemá),
- verze RouterOS (`ros_versions.py`: nepodporovaná, známá chyba; sekce `update`: zastaralá proti kanálu –
  o 4 a víc vedlejších verzí je varování, jinak informace),
- zálohy zařízení (vypnuté, selhaly, žádná, starší než 8 dní), synchronizace času,
- účty zákazníka bez dvoufázového ověření (nález lokality, oblast `controller`).

Každý nález má oblast (`exposure`, `access`, `updates`, `backup`, `time`, `controller`). Skóre zařízení = 100 −
srážky (kritický 30, varování 10, informace 2), s kritickým nálezem nejvýš 40. Skóre lokality = průměr zařízení −
srážky za nálezy lokality, s kritickým nálezem nejvýš 49. Zařízení bez inventury nastavení (nespravované přes API)
skóre nemá a do průměru se nepočítá. Čísla jsou orientační, ne norma.

Oprava jedním klikem zůstává jen u nálezů z `hardening.FIXES` (plán s automatickým návratem); ostatní mají příkaz
ke zkopírování.

## Provoz podle klientů – NetFlow z brány (`flow.py`)

Aktivita → Provoz (`loadFlow`, `GET …/sites/{id}/traffic?hours=&client=`). Brána lokality posílá NetFlow v9 tunelem,
controller z toků skládá hodinové součty. Obsah provozu se nevidí – jen kdo s kým, protokol, port a objem.

- **Cesta dat** je stejná jako u logů: brána posílá na tunelovou adresu koncentrátoru, ten toky přeloží (dst-nat)
  na controller a zdroj zůstane tunelová IP brány; podle ní se tok přiřadí zařízení. Pravidla koncentrátoru
  (`mtc: netflow ze zarizeni`, `mtc: netflow na controller`) jsou ve skriptu z `concentrator.py` – **na už běžící
  koncentrátor je potřeba skript nahrát znovu** a na controlleru povolit UDP `flow.port` (2055) od koncentrátoru.
- **Příjem** běží ve službě `mtc-syslog` (druhý UDP port vedle syslogu; když ho nejde otevřít, logy běží dál).
  `flow.Parser` čte NetFlow v5, v9 a IPFIX podle šablon (šablony po zdroji a source id), neznámá pole přeskočí.
- **Zapnutí** po bráně (`device.flow_enabled`, `POST …/devices/{id}/flow`, příkaz `flow` přes check-in, audit
  `device.flow`): na bráně jen cíl v `/ip traffic-flow target` (pozná se podle adresy a portu) a `enabled=yes
  active-flow-timeout=1m`. Cizí cíle zůstávají; při vypnutí se traffic-flow vypne, jen když jiný cíl není.
- **Klient a směr** (`classify`): klient = strana s neveřejnou adresou. U příchozího toku je cílem veřejná adresa
  brány a klient se bere z adresy po překladu (pole 226). IPv6 klienti mají veřejné adresy – tam je klientem zdroj.
  Mezi dvěma vnitřními adresami (provoz mezi VLAN přes bránu) je klientem ten, kdo se ptá: odpověď služby
  (z nižšího portu na dočasný port ≥ 32768, nebo z portu < 1024) se přičte k jeho toku jako stažená data
  (`_reply`). Dřív se odpovědi serveru počítaly jako jeho pokusy o nové porty a hlásily se jako skenování.
  Skenování portů (`flowwatch.detect`) navíc počítá jen porty pod 32768.
- **Uložení** `flow_hourly` (migrace 0038): brána × hodina × klient × protistrana × protokol × port služby →
  bajty ven / dovnitř, pakety, toky. Zápis po 5 minutách; na bránu a hodinu nejvýš `flow.max_rows_per_hour` (500)
  řádků, zbytek se sečte po klientech do řádku „ostatní“ (peer 0.0.0.0, proto 0, port 0); uzavřené hodiny se
  jednou za hodinu doúklízí (`compact`). Retence `flow.retention_days` (30). Pojistka `flow.max_packets_per_minute`.
- **Omezení:** brána vidí jen provoz přes své CPU (ne provoz přepínaný čipem uvnitř VLAN). Jména protistran se
  nepřekládají, služba je odhad z portu. Na skutečném RouterOS zatím neověřeno – hlavně jaká pole šablona nese
  (adresa po NATu) a zda FastTrack toky nezkresluje.

**Oprava po nasazení na skutečné síti (migrace 0039):** přeskakování MAC a podezření na smyčku počítají jen
jisté polohy (`client_move.firm` – klient na koncovém portu). Poloha odhadnutá na sdíleném nebo páteřním portu
(uplink, bonding, VLAN rozhraní, spoj) se mezi inventurami mění sama a dávala plané kritické poplachy.
Hlídané úseky, které jsou dole ke stejné protistraně, dávají jeden alert u protistrany místo jednoho za úsek.
Přehled: rádio, které drží spoj mezi našimi zařízeními, se nepočítá mezi nejvytíženější AP.
Hlídaný úsek si při každém objevování spojů (`wlink.discover`) přepočítá adresu protistrany z aktuální inventury –
po změně adresy z DHCP se pinguje na novou. Karta klienta má záložku **Provoz** (`loadClientTraffic`): graf portu,
na kterém klient je (`…/devices/{id}/traffic`), a pokud brána sbírá NetFlow, i služby a protistrany podle jeho IP.
Otevírá se i klikem na klienta v Přehledu.

## Bezpečnostní revize (listopad 2026)

Prošlo se přihlášení a relace, oprávnění koncových bodů, izolace zákazníků (RLS), skládání SQL, skripty RouterOS,
ohlašování zařízení, tajemství, nahrávání souborů, vkládání do stránky a spouštění procesů. Opraveno:

- **Hádání kódu MFA.** Ověření kódu nemělo limit a správné heslo nulovalo počítadlo chybných pokusů – kdo znal
  heslo, mohl šestimístný kód zkoušet donekonečna. Chybný kód se teď počítá jako chybné heslo, počítadlo nuluje až
  dokončené přihlášení, po pěti chybách se účet na 15 minut zamkne a rozdělané relace (bez MFA) skončí. Zamčený
  účet nepustí ani správný kód. K tomu limit 10 pokusů za minutu na uživatele.
- **Tokeny v přístupovém logu.** Adopční token a klíč lokality jsou v cestě URL (RouterOS fetch to jinak neumí).
  Uvicorn je do logu píše jako `***` (`web.app.RedactTokens`), šablony nginx takové požadavky nelogují
  (`map $request_uri $mtc_loggable`). U už nainstalovaného nginx je potřeba šablonu přenést ručně.
- **Paměť příjmu NetFlow.** Strop klíčů v paměti platí i pro řádky „ostatní“ – adresy klientů si odesílatel může
  vymýšlet.
- **Export zápůjček do CSV.** Buňka začínající `= + - @` (hostname posílá klient v síti) se uvozuje apostrofem,
  aby ji tabulkový procesor nespustil jako vzorec.
- Drobnosti: úklid slovníku limitu přihlášení, jméno rozhraní v doporučeném příkazu plánu kanálů přes `q()`,
  karta klienta z Přehledu nebere seznam klientů jiné lokality.

Vědomě ponecháno (nízké riziko, zapsáno, ať se na to nezapomene):

- Přidání uživatele prozradí správci zákazníka, zda e-mail už v controlleru má účet (jiného zákazníka).
- `role_binding` a `app_user` nejsou pod RLS (potřebuje je přihlášení); dotazy je filtrují podle zákazníka v kódu.
- Sériové číslo si zařízení při ohlášení hlásí samo – kdo má klíč lokality s automatickou adopcí, zařízení přidá.
  Klíč lokality je proto tajemství; jde otočit.
- Syslog a NetFlow jsou UDP bez ověření – v lokálním režimu je může kdokoli v síti podvrhnout pod adresou brány.
- Zámek účtu po pěti chybách jde zneužít k dočasnému zablokování cizího účtu (kdo zná e-mail a dostane se na
  přihlašovací stránku, která je jen ze sítě správy).

**Wi-Fi klienti s CAPsMANem.** Tabulka připojených klientů je na správci (CAPsMAN), klient ale patří AP, jehož
rádio ho drží. `clients.correlate` proto rozhraní správce překládá přes `wifidiag.iface_map`: podle MAC rozhraní,
podle MAC rádia a jména CAP (`/interface/wifi/radio` na správci, pole `cap` = identita AP, jen když ji má právě
jedno zařízení) a přes `master-interface` pro další SSID. Klient pak má `device` = AP a `port` = rádio AP;
od toho se odvíjí mapa, Přehled (signál podle AP, počty klientů) i historie polohy. Starý CAPsMAN (`/caps-man`)
se nepřekládá.

## Klienti → Rozbor připojení (`clientview.py`)

Výchozí pohled sekce Klienti (`loadClientView`, `cv*` v app.js; původní tabulka je druhá záložka „Seznam“).
Rozložení podle UniFi: filtry (stav, drát / Wi-Fi, AP, Wi-Fi síť, VLAN, výrobce) → seznam klientů → svislá časová
osa událostí → cesta klienta k internetu a tři grafy na společné časové ose (klient, jeho AP, lokalita) →
záznam připojení / provoz z NetFlow.

Jedna odpověď `GET …/sites/{id}/client-insight?mac=&hours=` skládá, co už máme: `wifidiag.client_journey`
(dráhy AP, signál, přechody, odpojení, nálezy), `infra.site_view` (cesta přes nadřazená zařízení k bráně),
skutečný kanál rádia (`wifi_monitor` na AP nebo rozhraní CAP na správci), počet klientů AP v čase (ze
`wifi_sample`, rozhraní správce přeložená na AP), cizí sítě na kanálu (`wifi_bss`) a `wanprobe.series`.
Provoz rádia AP, provoz portu u klienta na kabelu a NetFlow klienta si rozhraní dotahuje ze stávajících
koncových bodů.

Nově se ukládá jen přenesený objem Wi-Fi klienta: `wifi_sample.tx_bytes/rx_bytes` (migrace 0040) z pole `bytes`
registrační tabulky; `clientview.activity` z čítačů počítá rozdíly (čítač, který klesl, nebo jiné rádio = nové
připojení).

Co proti UniFi chybí, protože to RouterOS přes API nedává: opakované přenosy (TX retries), vytížení éteru,
rušení, seznam AP, která klienta slyší (ukazují se AP, na kterých klient v období skutečně byl), a rozpoznání
aplikací.

**Přihlášení a ověření ve dvou krocích** mají vzhled průvodce instalací (třídy `.auth*` ve style.css: přechodové
pozadí, karta, značka). Nastavení 2FA při prvním přihlášení ukazuje QR, tři kroky a klíč ke zkopírování; kód se
po šesté číslici odešle sám. Chyby se píšou přímo do formuláře (`authErr`). Když se QR nepodaří připravit,
je důvod vidět (dřív se chyba tiše zahodila a QR prostě chyběl); SVG s QR má pevné rozměry.

## Příprava zařízení před nasazením (`prep.py`)

Zařízení → Příprava: průvodce, kterým se naklikne konfigurace kusu, který ještě není v síti
(dnes jen role switch).

- **Podklad**: `prep.context()` vrací sítě lokality (z nastavení lokality, u lokality mimo řízení
  z VLAN zjištěných na zařízeních), VLAN správy a seznam modelů – vestavěné, modely zařízení, která
  controller zná (jména portů z inventáře), nebo ruční zadání počtu portů (`ether1…N`, `sfp-sfpplus1…M`).
- **Návrh** (`device_prep`, migrace 0041, RLS podle tenanta): jméno, model, volitelné sériové číslo,
  porty (`access` / `hybrid` / `trunk` / `off`, STP edge, PoE, popis), správa (VLAN, nativní na trunku,
  DHCP nebo pevná adresa + brána + DNS), co s nenastavenými porty (vypnout / výchozí VLAN).
  Stav `draft` (má blokující chybu) → `ready` → `deployed`.
- **Skript**: `prep.build()` převede návrh na model pro `switchcfg.config_body()` – stejný generátor
  jako převzetí switche do řízení, žádná druhá cesta. K němu enroll smyčka z `defaults`. Blokující chyby
  (VLAN správy nevede ven žádným portem, pevná adresa mimo síť…) skript nevydají.
- **Doručení**: jednořádkový příkaz do terminálu (stáhne `/enroll/{klíč}/prep/{id}` a resetuje zařízení
  na skript), nebo soubor `.rsc` pro reset s `run-after-reset` / Netinstall.
- **Párování**: `services.register_device()` volá `prep.pair()` – podle sériového čísla, bez něj jediný
  připravený návrh téhož modelu na lokalitě. Návrh přejde do
  `deployed`; schválení zůstává ruční. Párování je v auditu `device.register`.
- **Rozhraní**: schéma portů s výběrem tažením, Ctrl+klik a Shift+klik (rozsah), klávesnicí Enter/mezerník;
  průběžná kontrola, že VLAN správy vede ven.
- **Doručení bez spojení s controllerem** je první volba v kroku kontroly: soubor `.rsc` + příkaz pro reset
  s `run-after-reset` (sám pozná složku `flash/`). Jednořádkový příkaz je jen pro kus, který na controller vidí.
- **Spanning tree**: návrh nese režim (RSTP / MSTP) a u MSTP jméno a revizi regionu; výchozí hodnota je to,
  co převažuje na bridgích lokality (inventura čte `region-name`, `region-revision`). VLAN zůstávají v CIST,
  mapování do MSTI se nepřenáší (průvodce na to upozorní).
- **VLAN správy u lokality mimo řízení** (`_guess_mgmt`): síť, ve které má adresu nejvíc zařízení; netagovaná
  síť se stejným rozsahem (táž síť viděná z brány) se z nabídky vypustí.

## Chyby controlleru v rozhraní

- Neošetřená výjimka: `web.app.internal_error` vrátí `500` s `{"detail", "error_id", "kind": "internal"}` a zapíše
  `mtc-error <kód> <metoda> <cesta bez tokenů>: <typ výjimky>`; traceback vypíše uvicorn hned za tím. Text výjimky
  se do odpovědi nedává (může nést data).
- `api()` v rozhraní z 5xx a z výpadku spojení udělá `fault()`: trvalou hlášku s tlačítkem Podrobnosti a dialog
  s údaji ke zkopírování. Výpadek/restart je jedna hláška a zmizí sama při první úspěšné odpovědi; vnitřní chyba
  je jedna na akci (s počítadlem opakování) a zavírá ji uživatel.

## Zavírání překryvných vrstev

Jedno místo (`layerList()` / `closeTopLayer()` v `app.js`): Esc zavře vždy jen nejvyšší vrstvu v pořadí
dialog → editor portu → panel klienta → detail zařízení; každý dialog má × vpravo nahoře. Klik mimo okno zavírá
jen dialogy bez rozepsaných údajů (verze záloh, optimalizace kanálů, přidání zařízení, chyba) – formulář by přišel
o data. Nový dialog nebo panel se přidá do `layerList()`, vlastní obsluhu Esc nedostává.

## Upozornění: skupiny a ztlumení (`alertmute.py`)

- **Zvonek a odznak Aktivity** počítají jen to, co čeká na člověka: otevřená upozornění, která nejsou potvrzená
  ani ztlumená. Potvrzená a ztlumená zůstávají v seznamu vidět.
- **Skupiny**: tři a víc otevřených upozornění stejného druhu a závažnosti se v seznamu sbalí do jednoho řádku
  (počet, druh, zařízení) s „Potvrdit vše“ a „Ztlumit druh…“.
- **Ztlumení na čas** (`alert_mute`, migrace 0042, RLS): pravidlo druh + volitelně zařízení a předmět, na 1 h až
  30 dní. Je to pravidlo, ne příznak na alertu – platí i pro alert, který se mezitím zavře a znovu otevře.
  Ztlumené upozornění se neposílá (`notify.deliver` ho vynechá už ve výběru, takže nezabírá frontu) a nepočítá se
  do „K řešení“ na přehledu; když po skončení ztlumení ještě trvá, odešle se – stejně jako u servisního okna.
- API: `POST …/alerts/{id}/mute {scope: alert|device|kind, hours}`, `DELETE …/alert-mutes/{id}`; audit
  `alert.mute` / `alert.unmute`.

### Příprava: fáze nasazení, porovnání, štítek

- **Fáze** (`stage` ve výpisu návrhů): `draft` → `ready` → `fetched` (skript stažen souborem nebo vyzvednut
  zařízením; `device_prep.fetched_at`, migrace 0043) → `checked_in` (zařízení se ohlásilo a spárovalo) → `adopted`.
- **Porovnání s návrhem** (`prep.compare`, `GET …/prep/{id}/compare`): z inventury zařízení (bridge porty,
  bridge VLAN, ethernet) proti modelu z návrhu – jméno, vypnuté porty, PVID, tagované VLAN. Jen ukazuje rozdíl,
  nic nevrací; pozdější změny přes controller jsou legitimní.
- **Štítek**: tisková podoba „které porty jsou co“ (`#print-area`, `@media print`), tiskne prohlížeč.

## Zobrazení na telefonu

Jeden blok `@media (max-width: 760px)` na konci `style.css` (musí být poslední – starší zlomy přebíjela pozdější
pravidla pro desktop): hlavička ve dvou řádcích (hledání, zvonek, uživatel / zákazník, Správa, lokalita), navigace
jako pevná spodní lišta, boční panely a detail zařízení přes celou obrazovku, upozornění jako karty pod sebou,
filtry zařízení skryté (zůstává hledání a stav), široké tabulky se posouvají do strany. Cíl jsou tři úkony
v terénu: co hoří, stav zařízení, schválení čekajícího kusu – ne plná správa.

### Příprava: LACP bondy

- Návrh nese `bonds: [{name, ports, lacp_rate}]` (2–8 portů, port nejvýš v jednom bondu). Členové mají společné
  nastavení – `validate` ho bere z prvního člena (PoE zůstává po portech). `build` nahradí členy jedním portem
  modelu s `bond` (stejný tvar jako u převzetí switche), takže `switchcfg.config_body` vytvoří
  `/interface bonding … mode=802.3ad` a do bridge a VLAN tabulky dá bond, ne členy.
- Průvodce: 2+ vybrané porty → „Spojit do LACP bondu“. Klik na člena vybere celý bond (i přes Ctrl/Shift/tažení),
  takže se VLAN vždy nastavují společně; ve schématu mají členové přerušovaný rámeček a značku L1, L2…
- Správa (detail zařízení → Porty): klik na člena bondu vybere bond – zvýrazní se všechny jeho porty a otevře se
  nastavení bondu. Samotný port (popis, PoE) je v nabídce pravého tlačítka → Upravit port.
- Porovnání s návrhem hlásí bond s jinými členy jako rozdíl.

### Příprava: správa na VLAN rozhraní

Skript z Přípravy dělá správu podle návodu MikroTiku „Basic VLAN switching“ (`mgmt.style = "vlan"` v modelu pro
`switchcfg.config_body`): bridge má `pvid=1`, `frame-types=admit-only-vlan-tagged` a je v VLAN správy **tagovaný**,
nad ním je `/interface vlan` `vlan<id>-mgmt` a na něm DHCP klient nebo pevná adresa. Převzetí do řízení zůstává
u stylu „bridge“ (bridge má `pvid` = VLAN správy, adresa přímo na bridgi). Až půjde lokalita s připravenými switchi
do řízení, je potřeba styly sjednotit, jinak sladění navrhne správu předělat – zatím nevyřešeno.

### Příprava: IPv6

Návrh nese `ipv6: {mode: off|auto|static, address, gateway}`; výchozí je `off`. Skript nastaví `/ipv6 settings`
(`off` → `disable-ipv6=yes`; `auto` → `forward=no accept-router-advertisements=yes`, tedy SLAAC jako koncové
zařízení; `static` → adresa na rozhraní správy `vlan<id>-mgmt` s `advertise=no`, volitelně výchozí trasa, RA se
ignorují; link-local brána dostane `%rozhraní`). Příkazy jdou přes `on-error`, aby selhání IPv6 neshodilo ohlášení
controlleru. Týká se jen switche samotného, ne provozu IPv6 mezi porty.

## Porty: jedno místo, cestování v čase, provoz klienta na portu

- Záložka Zařízení → „Porty switchů“ je zrušená (duplikovala sekci Porty). S ní odešla hromadná úprava portů napříč
  switchi a karta LACP/MLAG; hromadná úprava v rámci jednoho zařízení zůstává v detailu zařízení → Porty.
- **Cestování v čase** v sekci Porty: klik nebo tažení po časové ose nastaví čas, `GET …/sites/{id}/ports/at?t=`
  (`porthistory.at`) vrátí, co bylo tehdy jinak. Historie portů jsou změny (`port_event`: old → new), ne snímky:
  hodnota v čase T je `old` první změny po T, jinak dnešní hodnota. Klienti na portech se berou z `client_session`
  a `client_move` (`timemachine.sessions_at`). Spojení mezi spravovanými zařízeními a chyby historii nemají –
  zůstávají dnešní / prázdné a rozhraní to říká. Osa je nově i pro celou lokalitu, ne jen pro jedno zařízení.
- **Klient na portu**: popisek i detail portu předávají kartě klienta místo připojení (zařízení, port, počet klientů
  na portu), takže záložka Provoz kreslí provoz jeho portu; dřív zůstávala prázdná.

### Porty: lepivá osa a pravý panel portu

- Časová osa drží na místě při rolování (`position: sticky`; karta `#pm-ux` kvůli tomu neroluje sama, široká tabulka
  se posouvá uvnitř `.pm-content`). Osa má vlastní tlačítko skrýt / zobrazit, levý panel filtrů své.
- Výběr portu už tabulku nefiltruje, jen zvýrazní řádek a otevře **pravý panel** (`#pm-side`, `pmSide()`):
  - *Nastavení* = stávající editor portu (`loadPortEditor(port, {dev, box, embedded})`) vykreslený do panelu –
    stejná cesta plán → použití s automatickým návratem, žádný nový kód měnící zařízení;
  - *Statistiky a deník* = přehled portu, zdraví a chyby (`pmPortDetail`), klienti na portu s tlačítkem Provoz,
    deník změn portu za 7 dní (`/devices/{id}/port-history`).
  V minulosti (kurzor na ose) je panel jen ke čtení. Esc zavírá panel přes `layerList()`.
- **Tabulka MAC na portu**: `porttools.site_ports` vrací u klientů i `vlan` a `since` (začátek otevřené relace
  z `client_session`); panel ukazuje, kdo je na portu, v jaké VLAN a jak dlouho.
- **Deník s akcemi lidí**: `GET …/port-history?port=X&actions=1` přimíchá k událostem portu i to, co s ním kdo
  udělal přes controller (`porthistory.actions`): plány modulu `ports`, které se portu týkají (jednotlivé i hromadné),
  se stavem (čeká na schválení / provedeno / vráceno…) a příkazy restart PoE a restart portu – vždy s e-mailem autora.

## Paměť mapy lokality: zařízení neskáčou mezi spoji

Strom v Mapě lokality (`infra.site_infra`) se dřív počítal při každém dotazu jen z toho, co zařízení právě hlásí.
Když jedno zařízení při inventuře nevrátilo sousedy ani tabulku MAC (REST chyba sekce, timeout), přestalo být
kandidátem na rodiče a jeho potomci přeskočili o patro výš – bez pohybu kabelu. (Rozbor: vnější revize tikoci.)

`infra_state` (migrace 0044, RLS) drží pro každé zařízení dvě věci:

- **poslední neprázdný pohled na sousedy** (`seen`, `{port: [zařízení]}`): když zařízení teď nevidí nikoho, mapa
  použije tenhle (do stáří `MEMORY_H` = 24 h). Chybějící data znamenají „nevím“, ne „nikdo“. Uzel je v mapě
  čárkovaný a mapa to napíše do upozornění.
- **ustáleného rodiče** (`parent`, porty spoje): jiný rodič se projeví, až vyjde `HOLD` = 3× po sobě; do té doby
  drží ustálený (uzel má `uncertain = "held"`). Skutečné přepojení kabelu je tedy v mapě vidět zhruba po 15–20 min.

Paměť se učí jen v pravidelném kroku (`timemachine.snapshot` → `site_view(..., learn_tenant=…)` → `infra.learn`),
jednou za 5 minut na lokalitu; čtení z API ji nemění. `site_infra` vrací `_learn` (syrový pohled a syrový strom),
ze kterého se učí – syrový, ne ustálený, jinak by se paměť potvrzovala sama. Stejnou paměť používá i přehled
uplinků v seznamu zařízení. Ustalování platí pro strom od brány (lokalita se spravovanou bránou); pohled z paměti
platí vždy.

**Topologie (Mapa → Linky)** jde ze stejného ustáleného stromu (`infra.topology_view`). Dřív se každý záznam sousedů
kreslil jako hrana – MNDP projde bridgi, takže každý „sousedil“ s každým – a kostra se v rozhraní stavěla od uzlu
s nejvíc hranami, takže se obrázek přeskupil s každou tenčí inventurou. Teď: hrany mezi spravovanými zařízeními
jsou jen přímé spoje ze stromu, kořen určuje server (`root`), nespravovaný soused visí na jediném zařízení (na tom,
které ho vidí na portu nevedoucím k rodiči ani potomkovi, nejhlouběji ve stromu).

**Rychlejší odezva na skutečnou změnu:**
- co vychází z dnešních dat jinak než ustálené zapojení, je vidět hned jako `pending` (v Topologii čárkovaná
  oranžová hrana „možné nové zapojení“), aniž by se obrázek přeskupil;
- jistá změna se potvrzuje už po `HOLD_SURE` = 2 krocích: původní rodič má čerstvý pohled a zařízení za starým
  portem už nevidí, nový rodič má pohled taky čerstvý. Slepý rodič (bez pohledu) tuhle zkratku nespustí – přesně
  ten případ, kvůli kterému paměť existuje.

## Cizí zařízení: Ubiquiti airOS jen pro čtení

Síť zákazníka nebývá jen MikroTik. Bezdrátový spoj z NanoStation je pro controller průhledný most: v mapě vypadá
jako kabel nebo jako „nespravované zařízení“ a o jeho stavu nevíme nic. Modul `extdev.py` proto umí zařízení jiných
výrobců **číst** – nic v nich nenastavuje, nerestartuje ani neaktualizuje.

**Zdroj dat.** Zatím druh `airos`: webové rozhraní airOS 8 (přihlášení `POST /api/auth`, stav `GET /status.cgi`).
SNMP u těchhle rádií umí jen v1, 32bitová počítadla a stav spoje vrací neúplně; `status.cgi` dává z jednoho dotazu
oba konce spoje (blok `remote`), očekávaný signál a kapacitu. Proto stačí přidat jeden konec – protistrana se
v seznamu ukáže sama („přes …“). Vedle toho druh `snmp` pro všechno ostatní – viz „Cizí zařízení přes SNMP a šablony“.

**Bezpečnost.**
- Certifikát zařízení je vlastní. Při přidání se nejdřív jen přečte jeho otisk (`fetch_fingerprint` – naváže TLS,
  nic neposílá), člověk ho potvrdí a uloží se jako `cert_fp`. Přihlašovací údaje jdou jen spojením, jehož
  certifikát má přesně tenhle otisk (`rosapi._PinnedConnection`); jinak dotaz skončí chybou a zařízení přejde do
  stavu `error`. Nový certifikát se přijímá výslovně (Přístup → Načíst certifikát → Uložit).
- Heslo je v `ext_device` jen zabalené `SecretBox`em s kontextem `ext:<id>:password`; do auditu ani logu nejde.
- Adresa musí být IP adresa (ne jméno, ne loopback/link-local) – controller se ptá přímo ze své sítě, tedy
  v místním režimu nebo po směrované síti zákazníka. Přes tunel SSTP se zatím neptá.
- Relace airOS se drží v paměti workeru (`_sessions`), aby se controller nepřihlašoval každou minutu znovu.

**Data.** `ext_device` (0045): přístup, připnutý otisk, stav `new|ok|error`, počet neúspěchů, poslední stav v naší
podobě (`normalize`), `link_lost` (od kdy spoj nemá protistranu). `ext_sample`: průběh signálu a kapacity po pěti
minutách, 45 dní. Obě tabulky pod FORCE RLS. Worker se ptá jednou za minutu (`extdev.poll`).

**Čtení stavu.** `normalize` převádí `status.cgi` na signály v dBm a kapacity v kb/s. airOS udává očekávaný signál
po směrech (dl = AP → stanice, ul = stanice → AP); `signal_expect` je vždy hodnota pro to, co dané zařízení slyší,
takže se podle role otáčí. `build` (čistá funkce) skládá z uložených stavů spoje – spoj viděný z obou konců je
jeden (klíč `<MAC AP>-<MAC stanice>`) – a zjištění:

| kód | kdy | závažnost |
|---|---|---|
| `down` | zařízení třikrát po sobě neodpovědělo | warning |
| `link_down` | spoj PtP je 2 minuty bez protistrany | critical |
| `signal` | signál o ≥ 6 dB horší než očekávaný | warning |
| `channel` | dva spoje lokality na překrývajících se kanálech | warning |
| `firmware` | různý firmware na koncích spoje | info |
| `memory` | volná paměť pod 15 % | info |

Jeden dva nepovedené dotazy spoj z přehledu nesmažou (`_usable`) – použije se poslední známý stav.

**Místo v síti a alerty.** Port MikroTiku, na kterém cizí zařízení visí, se bere z přehledu klientů lokality podle
jeho MAC adres (`_where`). Tabulka `alert` je vázaná na spravované zařízení, proto se zjištění ukládají jako alerty
`ext_<kód>` k tomuhle MikroTiku, jinak k bráně lokality; lokalita bez spravovaného zařízení alerty nemá (zjištění
jsou vidět v rozhraní). Ztlumení funguje jako u ostatních alertů.

**Rozhraní.** Zařízení → Cizí: seznam se signálem proti očekávanému, kapacitou a portem MikroTiku, zjištění, panel
přidání (zkouška → potvrzení otisku → přihlášení → přidání). Spoje: pod spoji MikroTik tabulka spojů cizích
zařízení a karta spoje – schéma, kde spoj v síti leží, oba konce, průběh signálu s očekávanou hodnotou, co s tím
a odkazy do airOS. Zakreslení do Mapy a Topologie viz „Cizí zařízení v mapě“.

API: `GET/POST …/sites/{id}/ext`, `POST …/sites/{id}/ext/probe`, `GET …/sites/{id}/ext/links/{klíč}`,
`PUT/DELETE …/ext/{id}`.

## Cizí zařízení přes SNMP a šablony

Druhý druh cizího zařízení (`ext_device.kind = 'snmp'`): cokoli, co umí SNMP v1 nebo v2c – switch se SwOS, UPS,
rádio. Co se z něj čte, neurčuje kód, ale **šablona**.

**Klient** (`snmp.py`) je vlastní, jen stdlib: BER kódování, GET / GETNEXT / GETBULK přes spojený UDP soket,
kontrola request-id, omezený počet opakování a řádků. Odpověď je cizí vstup – každá délka se hlídá a rozbitý paket
skončí `SnmpError`, nikdy jinou výjimkou (test s náhodně přepsanými bajty). U v1 jedno chybějící OID shodí celý
dotaz, proto se vyřadí a dotaz se zopakuje. SNMPv3 není.

**Šablona** (`snmptpl.py`, tabulka `snmp_template`, migrace 0046): výrobce, model, **verze**, volitelně začátek
sysObjectID pro rozpoznání, příznak „číst porty“ a nejvýš 40 hodnot `{label, oid, unit, scale, min, max}`.
- Šablony jsou společné pro všechny zákazníky. Číst je smí každý (výběr při přidání), měnit jen superadmin
  (Systém → Šablony SNMP); RLS to vynucuje i v databázi (`read_all` + zápis jen `mtc_is_operator()`).
- Změna obsahu (porty, hodnoty, rozpoznání) zvedne verzi o jedna; přejmenování ne. Každá změna jde do auditu
  (`snmptpl.create/update/delete`). Šablonu, kterou používá zařízení, nejde smazat (FK `ON DELETE RESTRICT`).
- Zařízení čte vždy podle aktuální verze své šablony; verze, podle které se četlo naposledy, je v uloženém stavu.
- Migrace zakládá dvě výchozí: „Obecné · Porty a systém (IF-MIB)“ a „Ubiquiti · airMAX AC (airOS 8, SNMP v1)“ –
  ta druhá vychází ze skutečného výpisu NanoStation 5AC loco.

**Čtení** (`extdev.snmp_read` → `normalize_snmp`): systémová skupina vždy; s příznakem portů sloupce `ifTable`
a `ifXTable` (jméno, popis, stav, rychlost, MAC, počítadla, chyby), nejvýš 128 rozhraní; hodnoty šablony jedním
dotazem. Rychlost provozu se počítá z rozdílu počítadel proti minulému dotazu: 64bitová (`ifHC*`) se použijí,
když je zařízení má (jen v2c), jinak 32bitová s dorovnáním přetočení; po restartu zařízení nebo po pauze delší
než 15 minut se rychlost jednou vynechá. Hodnota mimo meze šablony dává zjištění `value` → alert `ext_value`.

**Bezpečnost.** Community jde u v1/v2c sítí nešifrovaně – rozhraní to při přidání říká a doporučuje čtecí
community a síť správy. V DB je zabalená `SecretBox`em stejně jako heslo airOS a nikde se nevypisuje. Adresa
musí být IP adresa sítě zákazníka (stejné omezení jako u airOS), výchozí port 161.

**Rozhraní.** Přidání: druh SNMP → adresa, verze, community, šablona („Vybrat podle zařízení“ ji zvolí podle
sysObjectID) → zkouška ukáže jméno, počet portů a hodnoty, které zařízení podle šablony vrací → přidání. Detail
zařízení: systémové údaje, hodnoty ze šablony, porty s rychlostí, provozem a chybami. Historie hodnot a portů se
zatím neukládá.

API: `GET/POST /api/admin/snmp-templates`, `PUT/DELETE /api/admin/snmp-templates/{id}`; přidání a zkouška jdou
přes stejné cesty jako airOS s `kind: "snmp"`, `snmp_version`, `template_id` a community v `password`.

## Cizí zařízení v mapě a topologii

Cizí rádia jsou mosty. Ve stromu spravovaných zařízení je spoj vidět jen jako port, za kterým je další zařízení
a „nějací drátoví klienti“ – tedy přesně to, z čeho `insert_unmanaged` odhaduje nespravovaný switch. Zakreslení
proto nestaví nový strom, ale dává jméno tomu, co v něm už je.

- `extdev.placements` vrací spoje a zařízení SNMP s portem MikroTiku, na kterém visí (`_where`, podle MAC adres
  v přehledu klientů). Obě rádia jednoho spoje bývají vidět na stejném portu rodiče – port potomka je uplink
  a ten se jako poloha klienta nebere – takže stačí poloha kteréhokoli konce. Bez známého portu se nic nekreslí.
- **Mapa** (`infra.place_ext`, po `insert_unmanaged`): odhadnutý uzel na daném portu se promění ve známý spoj
  nebo switch (`xt` s údaji, `guess = false`) a MAC adresy cizího zařízení zmizí z jeho klientů; kde odhad není,
  uzel se vloží mezi rodiče a potomka na tom portu; kde za portem nic spravovaného není, přibude jako list.
  Uzel zůstává druhu `hub`, takže ho umí i starší kód (cesta klienta, snímky pro cestování v čase).
- **Topologie** (`infra.overlay_topology`): uzel na hraně z portu, kde zařízení visí; soused, kterého cizí
  zařízení ohlásilo samo (LLDP/MNDP) a je to tentýž kus (jméno nebo adresa), se nekreslí podruhé.
- Rozhraní: uzel spoje (≋) má barvu podle zjištění a úsek za ním k dalšímu zařízení je tečkovaný – vzduch; uzel
  zařízení SNMP (▤) ukazuje počet aktivních portů. Klik otevře kartu spoje, resp. Zařízení → Cizí.

**SwOS.** Switche MikroTik se SwOS (ověřeno na výpisu z CSS106-1G-4P-1S, SwOS 2.16) odpovídají na SNMP v1
a přesto vracejí 64bitová počítadla `ifHC*`; `snmp_read` proto čte `ifXTable` vždy a 32bitová použije jen tam,
kde 64bitová nejsou. Výchozí šablona „MikroTik · SwOS (porty)“ (migrace 0047) se nabídne podle sysObjectID
`1.3.6.1.4.1.14988.2`. SwOS vrací i tabulku MAC adres po portech (BRIDGE-MIB) – z ní půjde určit, co visí za
kterým portem cizího switche; zatím se nečte.

**Sousedé mimo správu jen jednou** (`infra.dedupe_externals`). Discovery se šíří celou sítí – rádio Ubiquiti na
spoji mezi dvěma switchi „vidí“ každý switch na uplinku nebo na portu k dalšímu switchi a mapa ho s volbou
„Další zařízení“ kreslila na každém z nich. Soused se proto nechává jen tam, kde opravdu je: na koncovém portu,
kde je vidět; jinak u nejhlubšího portu směrem dolů (leží na spoji); a je-li vidět jen přes uplinky, u zařízení
nejblíž kořeni. Cizí zařízení, které známe a kreslíme jako spoj nebo uzel, mezi „dalšími zařízeními“ není vůbec.

**Discovery jen v síti správy.** Na zabezpečených sítích běží discovery jen na rozhraní VLAN správy (interface
list s VLAN rozhraním na bridge). Soused je pak hlášen na „vlan93-bridge“, ne na portu, a vidí ho tak každé
zařízení v té VLAN. Pro spoje mezi spravovanými zařízeními se proto už dřív bere tabulka MAC adres bridge; totéž
teď platí pro sousedy mimo správu: je-li soused hlášen na virtuálním rozhraní, jeho port se dohledá podle MAC
v tabulce (`bridge_hosts`). Kde MAC v tabulce není, port zůstane prázdný a soused se nakreslí jen jednou
a bez portu – rozhraní VLAN se jako port nikdy nekreslí.

## Inventura: rychlé a pomalé sekce, zátěž procesoru z ohlášení

Inventura je 66 dotazů REST na zařízení. Na běžném hardwaru se ztratí, na slabém jádře (CRS112-8P-4S, 400 MHz)
je každý dotaz vidět a pět minut mezi inventurami nestačí, aby se procesor vrátil do klidu.

- Sekce v `inventory.SLOW` (nastavení služeb, uživatelé, firewall, balíčky, skripty, DHCP volby, směrování… – 44 z 75) se mění
  jen zásahem správce. Čtou se při **plné** inventuře: jednou za `SLOW_EVERY_MIN` (60 min), při první inventuře
  a hned po změně konfigurace přes controller (`inventory_at` NULL). Mezi tím jde jen 29 rychle se měnících sekcí
  (stav, porty, sousedé, tabulka MAC adres, klienti, DHCP leases). Čas poslední plné je `device.inventory_full_at`
  (migrace 0048).
- Částečná inventura přepisuje jen sekce, které přinesla; chyby pomalých sekcí z poslední plné zůstávají zapsané.
- Důsledek: ruční změnu pomalé sekce mimo controller (např. pravidlo firewallu ve WinBoxu) uvidí controller
  nejpozději do hodiny, ne do pěti minut.
- **Zátěž procesoru** (`resource.cpu-load`) čtená při inventuře je zkreslená samotnou inventurou. Zařízení ji
  posílá samo každou minutu při ohlášení (`last_status.cpu`, změřeno před odesláním); je-li ohlášení čerstvé
  (do 3 minut), uloží se tahle hodnota a původní zůstane v `cpu-load-inventory`.

## Hlídání souladu STP a MSTP

Nastavení, které musí být na všech switchích lokality stejné (`stp.consistency`): protokol (RSTP × MSTP), u MSTP
jméno a revize regionu, a způsob počítání ceny portu `port-cost-mode` (short × long, RouterOS 7.13+). Switch
s jiným nebo prázdným jménem regionu je pro ostatní cizí region; při míchání short a long nejsou ceny cest
srovnatelné a STP volí kořenové a blokované porty jinak, než správce čeká.

- `port-cost-mode` se čte zvláštní sekcí `bridge_cost` (pomalá), aby starší RouterOS kvůli neznámému poli
  nepřišel o celou sekci `bridges`. Kde ho zařízení nehlásí, do srovnání nevstupuje.
- Nesoulad je vidět v Mapa → STP (sloupce Region MSTP a Počítání ceny, hodnota menšiny zvýrazněná) a jako alert
  `stp_protocol` / `mstp_region` / `mstp_revision` / `stp_cost_mode` u brány lokality (`stp.alerts`).
- Přiřazení VLAN k instancím MSTP (`/interface/bridge/msti`) se zatím neporovnává.

**SNMP – verze a počet dotazů.** Zkouška před přidáním při mlčení zařízení zkusí i druhou verzi (SwOS a airOS
umí jen v1) a vrátí tu, na kterou zařízení odpovídá. Tabulka rozhraní se čte po řádcích s více sloupci v jednom
dotazu (`Snmp.table`) místo sloupec po sloupci – u šestiportového switche kolem deseti dotazů místo stovky.

**Cizí switch podle jeho tabulky MAC adres.** Poloha vlastní MAC cizího switche (`_where`) je nespolehlivá právě
tam, kde na ní záleží: switch na společném segmentu „vidí“ každé zařízení pod ním na svém uplinku a přehled
klientů ho přiřadí k některému z nich. Proto se u zařízení SNMP čte i BRIDGE-MIB (`dot1dTpFdbPort`, má ji i SwOS):
`extdev.placements` z ní složí, která spravovaná zařízení má switch za kterým portem (`behind`). `place_ext` pak
vezme port, za kterým je kořen mapy, jako uplink a zařízení za ostatními porty jako jeho potomky; odhadnutý
„nespravovaný switch“ nad nimi se promění v tenhle switch, a kde odhad není, switch se vloží mezi rodiče
a potomka. Bublina uzlu ukazuje uplink a „co za kterým portem“. V Linkách se zatím použije jen poloha MAC.

**Spoj podle tabulky MAC adres rádia.** airOS vrací tabulku mostu (`/brmacs.cgi?brmacs=y`: most, port, MAC) – čte
se stejnou relací hned po stavu a ukládá jako `{MAC: [kolikrát na kabelu, kolikrát na vzduchu]}`. Stejná adresa
může být v každém mostu (VLAN) jinde, o straně spravovaného zařízení proto rozhoduje většina přes všechny jeho
MAC adresy (`extdev.placements` → `sides`). `infra._link_below`: strana, kde je kořen mapy, je „nahoře“,
zařízení na druhé straně jsou za spojem; z tabulek obou konců platí průnik. `place_ext` pak uzly umisťuje od
vnějších (víc zařízení pod sebou) k vnitřním, takže dva spoje za sebou na jednom portu vyjdou za sebou
a zařízení visí pod tím spojem, za kterým opravdu jsou. Spoj, za kterým podle tabulky nic spravovaného není,
je list na portu a cizí potomky si nepřivlastní. Bez tabulky zůstává původní umístění podle polohy MAC rádia.

## Historie změn konfigurace (`changelog.py`)

Panel zařízení → **Změny**: kdo, kdy, odkud a jakými příkazy změnil konfiguraci; řádek jde rozkliknout na příkazy.
Skládá tři zdroje:

- **controller / automatika** – `config_plan` ve stavu použito, selhalo, vráceno, čeká na potvrzení; kdo plán
  schválil a skript, který se poslal. Plán bez člověka = automatika. Nic se neukládá podruhé.
- **mimo controller** – `/system/history` zařízení (akce, uživatel, čas, příkazy redo/undo, pokud je verze vrací),
  čtená při každé inventuře i u sledovaných zařízení. Nové položky podle rostoucího `.id`; ukazatel je v sekci
  inventury `history_cursor`, samotná historie se do inventury neukládá. Nejvyšší `.id` menší než minule = restart
  zařízení (historie je jen v paměti) → vše je nové. První čtení bere jen poslední týden. Čas položky se přepočítá
  podle rozdílu proti `/system/clock` (nezáleží na pásmu ani na špatných hodinách). Položky téhož uživatele do
  5 minut po sobě tvoří jednu změnu. Tabulka `config_change` (RLS, 400 dní). Odkud změna přišla (WinBox, SSH,
  adresa) se doplní z `device_log`, pokud zařízení posílá logy (řádky „… changed by winbox:admin@adresa“).
  Zápis servisním účtem controlleru mimo plán má zdroj `api` a ukazuje se jako controller; v době běhu plánu se
  skryje (je to tentýž plán).
- **porovnání záloh** – audit `device.config_changed` bez `by_controller`, když změnu nevysvětluje historie
  (žádná položka za 26 h před zálohou). Jméno chybí, rozklik ukáže rozdíl záloh.

Hodnoty hesel a klíčů se v příkazech nahrazují `***` před uložením (`changelog.redact`), u skriptů plánů při čtení.
Vracení změn a náhled s ruční úpravou příkazů (maketa 17) jsou další krok.

## Odolné čtení přes SNMP a paměť topologie

Malá zařízení (SwOS, UPS, rádia) odpovídají pomalu, zahazují dotazy a na široký dotaz někdy neodpoví. Klient
(`snmp.Snmp`) proto: opakuje nezodpovězený dotaz s delším čekáním, po první ztrátě vkládá mezi dotazy krátkou pauzu,
poškozený paket bere jako ztracený, dotaz na víc hodnot při chybě (příliš velká odpověď, obecná chyba, neúplná
odpověď) dělí na menší až po jednu hodnotu, a celé čtení má časový strop. Pravidelné čtení má 3 opakování, zkouška
z formuláře jedno.

`extdev.snmp_read` čte po částech: bez systémových údajů je zařízení nedostupné, ale porty, tabulka MAC adres
a hodnoty šablony se čtou každá zvlášť. Co se nepřečte, je v `failed` a `normalize_snmp` za to vezme poslední známý
stav (`partial` v datech; počítadla portů se přitom zahodí, aby příští rychlost nevyšla špatně). V detailu zařízení
je vidět, co chybí, a statistika posledního čtení (dotazy, ztracené, doba).

**Paměť topologie** (`fdb_keep`, `extdev.remember_fdb`): tabulka MAC adres zapomíná po pár minutách bez provozu
a občas se nepřečte celá; mapa podle ní řadí cizí switche a spoje mezi spravovaná zařízení a nesmí se kvůli tomu
přeskládávat. U MAC adres spravovaných zařízení se proto 7 dní drží, kde je cizí zařízení naposledy vidělo; nové
pozorování starší přepíše (přepojené zařízení se přesune hned). Platí pro SNMP i airOS.

## Kontrola nastavení VLAN (`analysis.pvid_findings`)

Na bridge s vlan-filtering se `pvid` každého portu (i samotného bridge) porovnává s ručně zapsanými řádky tabulky
`/interface bridge vlan`: `pvid_mismatch` (port je netagovaný v jiné VLAN, než kam ukazuje pvid), `pvid_tagged`
(port je ve VLAN svého pvid tagovaný), `untagged_multiple` (netagovaný ve více VLAN). Porty
`admit-only-vlan-tagged` a řádky, které si RouterOS přidal sám, se nepočítají. Rozpory (spolu s `bridge_not_tagged`)
se při uložení inventury zapisují do sekce `vlan_check` a hlásí alertem `vlan_conflict` – u všech adoptovaných
zařízení včetně sledovaných; controller sám nic neopravuje. Soulad VLAN mezi oběma konci linky se zatím nekontroluje.

Přehled lokality: **Nejvytíženější AP** počítá jen provoz rádiových rozhraní (`wifi*`, `wlan*`, `cap*`),
**Nejvytíženější switche** polovinu součtu příjmu a odeslání na kabelových portech (`ether*`, `sfp*`, `qsfp*`,
`combo*`) – AP se switchem je tak v obou žebříčcích každou částí provozu zvlášť. Počítadla portů se čtou při každé
inventuře (5 min) a skládají do hodinových průměrů (`interface_hourly`), ze kterých žebříčky počítají.
Nález `ingress_filtering_off` je u portu `admit-only-untagged-and-priority-tagged` jen poznámka.

## Intervaly čtení a hlídání zátěže (`polling.py`)

Nastavení → Čtení dat, po lokalitách: interval **provozu portů** (`site.poll_traffic_s`: 30 s až 10 min) a **inventury**
(`site.poll_inventory_min`: 2 až 30 min). Výchozí je 5 minut pro obojí – provoz se pak čte s inventurou a žádný
dotaz navíc nevzniká. Kde je interval provozu kratší, čte ho worker samostatně (`poll_traffic`): jeden dotaz na
`/interface` jen s počítadly, vzorky jdou do `interface_sample` jako z inventury, takže grafy a hodinové průměry
berou jemnější data bez dalších změn. Worker na to kontroluje každých 5 s, co je na řadě.

Zátěž: u zařízení se ukládá doba posledního čtení provozu a běžné inventury (`traffic_ms`, `inventory_ms`) a ukazuje
se spolu se zatížením procesoru z ohlášení. Zařízení s procesorem od 90 % nebo se čtením delším než čtvrtina
intervalu se z častějšího čtení na 15 minut samo vyřadí (`traffic_slow_until`, důvod v `traffic_slow_why`) a čte se
dál jen s inventurou; změna nastavení vyřazení ruší. Nepovedené čtení se opakuje až po celém intervalu.

## Skupiny (štítky) zařízení a klientů (`groups.py`)

Skupina je jen označení pro hledání, filtrování a hlídání; sama nic nenastavuje. Tabulky `grp` (jméno, barva,
`site_id` NULL = celý zákazník, jinak jedna lokalita; `watch`) a `grp_member` (zařízení podle id, klient podle MAC;
člen může být ve více skupinách). Jméno je jedinečné bez ohledu na velikost písmen, i mezi rozsahem zákazníka
a lokality. API `/tenants/{t}/groups` (seznam i s členy, založení i rovnou s členy), `/groups/{id}` (úprava,
smazání), `/groups/{id}/members` (přidat, odebrat); vše zapisuje audit.

UI: pole Skupiny v panelu klienta a zařízení – štítky, našeptávač existujících skupin, a když žádná nesedí, založení
nové (pro zákazníka nebo jen pro lokalitu) rovnou odsud. Štítky v řádcích seznamů, filtr „Skupina“ v levém panelu
Zařízení i Klientů (včetně „bez skupiny“), správa v dialogu Skupiny… (jméno, barva, hlídání, smazání).

Hlídání (`watch`): klient hlídané skupiny, který se 15 minut neozval (a naposledy byl vidět před méně než 14 dny),
dá alert `group_client_offline` u zařízení, kde byl naposledy vidět, jinak u brány lokality. Klient viděný čerstvě
v jiné lokalitě se nehlásí. Zařízení mají vlastní alert o nedostupnosti.

## NetFlow – krok 1: pětiminutové součty a nový přehled provozu

Návrh celku je v maketách 20–22 (přehled, klient a konverzace, zjištění a nastavení sběru). Postavený je krok 1:

- **`flow_5min`** (migrace 0053): brána × pětiminutovka × klient → bajty ven / dovnitř, toky. Bez protistrany
  a služby (ty zůstávají v `flow_hourly`), proto je tabulka malá; na bránu a pětiminutovku nejvýš 2000 klientů,
  zbytek do řádku 0.0.0.0. Drží se 48 hodin (`flow.FIVE_KEEP_HOURS`), úklid s hodinovou retencí.
- **`flow.site_traffic`**: řada po 5 minutách, dokud okno nepřesahuje 48 h a data jsou (`step` 300), jinak po hodinách.
  `from`/`to` vybírají úsek – klienti a součet přesně z pětiminutovek, protistrany a služby z hodin, do kterých úsek
  zasahuje. `group` (id skupiny) omezí provoz na klienty skupiny (podle jejich adres v lokalitě). U brány
  `flows_per_s` z poslední uzavřené pětiminutovky.
- **UI** (Aktivita → Provoz): plošný graf s výběrem úseku tažením, rozsah 1 h, filtr skupiny, karty kdo / kam / co.

Další kroky: jména cílů (DNS paměť brány), země a sítě (DB-IP), provoz klienta s konverzacemi, zjištění z provozu
a pravidla skupin, nastavení uchování a soukromí.

## NetFlow – krok 2a: jména cílů a provoz jednoho klienta

- **Jména cílů** (`dns_seen`, migrace 0054): worker každých 5 minut čte DNS paměť bran se zapnutým sběrem
  (`/ip/dns/cache/all`, `worker.poll_dns_names`) a `flow.names_from_cache` z ní skládá adresa → jméno, na které se
  klient ptal (řetěz CNAME se dohledá zpět k prvnímu jménu). Drží se 30 dní od posledního výskytu. Funguje jen pro
  klienty, kteří se ptají přes bránu. V přehledu se ukazuje zkrácené jméno (`flow.registrable`), celé v nápovědě.
  Jména jsou citlivější než adresy: API je vrací jen roli se správou (`names`), ostatní vidí adresy jako dosud.
  Protistrana z téže lokality se popíše jménem klienta.
- **Provoz klienta**: `conversations` (protistrana × služba, objemy, kdy, `fresh` = cíl, se kterým klient v předchozím
  týdnu nemluvil) a `baseline` (průměr za dny předchozího týdne proti posledním 24 hodinám, počet nových cílů).
  UI zvýrazní, když klient odeslal víc než trojnásobek obvyklého dne a aspoň o 100 MB víc.

Zbývá: země a sítě cílů (DB-IP), zjištění z provozu a pravidla skupin, nastavení uchování a soukromí.

## NetFlow – krok 2b: země a sítě cílů (`geoip.py`)

Rozsahy adres z DB-IP Lite (CC BY 4.0, v UI uveden zdroj „IP Geolocation by DB-IP“) v tabulkách `geo_range`
(`country` → kód země, `asn` → „AS číslo název“) a `geo_meta`; společné pro všechny zákazníky, zapisuje jen
provozovatel (RLS). Controller si nic nestahuje sám: `mtc-admin geoip-import country|asn soubor.csv[.gz]`
nahraje stažený soubor, `mtc-admin geoip-download [--month RRRR-MM]` stáhne oba z db-ip.com a nahraje – jen na
výslovný příkaz (kdo chce pravidelnost, pustí ho z vlastního časovače). Import nahradí celou sadu v jedné transakci;
nečitelný soubor stará data nesmaže. `geoip.lookup` hledá jen veřejné adresy (největší začátek rozsahu ≤ adresa
a kontrola konce). `flow.site_traffic` doplní protistranám `cc` a `asn`.

## NetFlow – krok 3: zjištění z provozu (`flowwatch.py`)

- **Skenování a hádání hesel** pozná kolektor z nezkrácené dávky (`flowwatch.detect`, volá `Collector._watch` při
  zápisu): `scan` = klient s ≥ 100 různými porty a drobnými pokusy, `sweep` = jeden port na ≥ 200 adresách (mimo DNS,
  čas, web), `brute` = ≥ 100 spojení jedné protistrany na port vzdálené správy (SSH, Telnet, RDP, WinBox, FTP, VNC,
  SMB) za dávku. Hodinové součty by tyhle drobné toky slily do řádku „ostatní“. Tabulka `flow_finding` (RLS), řádek
  na zdroj, aktivní 30 minut od posledního výskytu, úklid po 30 dnech.
- **Pravidlo skupiny** (`grp.rule`: `none` | `no_internet`): klient skupiny, který za 2 hodiny přenesl do internetu
  aspoň 1 MB (čas a DNS se nepočítají). Nic neblokuje.
- **Nezvyklý objem**: odesláno za 24 h víc než trojnásobek obvyklého dne (aspoň 3 dny dat) a aspoň o 1 GB víc;
  pro alerty se přepočítává jednou za 10 minut.

Alerty `flow_scan` (kritický), `flow_brute`, `flow_group`, `flow_volume` u brány; `site_traffic` vrací `findings`
pro kartu v přehledu provozu (klik přepne na provoz klienta).

Prahy a vypínače zjištění jsou nastavení lokality (`site.flow_watch`, Nastavení → Zabezpečení → Hlídání provozu,
API `/sites/{id}/flow-watch`): `scan`, `scan_ports`, `sweep_peers`, `brute`, `brute_flows`, `volume`, `volume_times`,
`volume_extra_mb`; ukládají se jen hodnoty odlišné od výchozích (`flowwatch.DEFAULTS`, meze `LIMITS`). Kolektor si
nastavení načítá s bránami jednou za minutu.

## NetFlow – krok 4: uchování, soukromí a čištění dat

Nastavení → **Data a soukromí** (po lokalitách):

- **Sběr provozu** (`site.flow_conf`, API `/sites/{id}/flow-conf`, `flow.conf` / `clean_conf`): `keep_5min_hours`
  (6–168, výchozí 48), `keep_days` (1–400, výchozí `flow.retention_days` z konfigurace), `audit_views` (výchozí ano –
  zobrazení provozu jednoho klienta zapíše audit `flow.view_client`), `nets` – sítě se zvláštním režimem:
  `no_peers` (kolektor u klientů té sítě nahradí protistranu 0.0.0.0, zůstane objem a služba) nebo `off` (tok se
  zahodí). Kolektor nastavení bere s bránami jednou za minutu; `flow.retention` maže podle nastavení lokality.
- **Čištění dat** (`datacare.py`, API `/sites/{id}/data`, `/data/purge`): přehled počtu a stáří provozních záznamů
  lokality (provoz, vzorky portů, logy zařízení, události portů, změny mimo controller, vyřešené alerty, historie
  cizích zařízení) a smazání starších než zvolený počet dní (0 = vše). Konfigurace, zálohy a audit mazat nejdou;
  každé smazání zapíše audit `site.data_purge`.

## Cíle notifikací

Spravují se v administraci: **Systém → Notifikace** (jen provozovatel; odkaz „Kam se posílají…“ je i v Aktivita →
Alerty a ve vyhledávání). Tabulka `notify_target` (migrace 0060, politika `operator_only`), modul
`notifytargets.py`: přidání, úprava, vypnutí, smazání, zkušební zpráva; každá změna jde do auditu
(`notify_target.*`). Tajemství je šifrované přes `SecretBox` s kontextem `notify_target:<id>`, z API se nevrací
(jen `has_secret`) a při úpravě se prázdné pole nemění. U cíle je vidět stav posledního odeslání (`status`).
API: `GET/POST /api/admin/system/notify-targets`, `PATCH/DELETE …/{id}`, `POST …/{id}/test`.

Cíle z `config.toml` (`[[notify]]`) platí dál a v rozhraní jsou jen ke čtení; `notify.all_targets` je spojí
s cíli z databáze (worker k tomu dostává klíč). Odesílá `notify.send`. Každý cíl má `min_severity`, volitelně
`tenants` a `language`.

| kind | co je v `secret_file` | další pole | poznámka |
|---|---|---|---|
| `nextcloud_talk` | tajemství bota | `url` konverzace | podpis HMAC v hlavičce |
| `json` | tajemství podpisu | `url` | tělo `{alert, resolved, text}`, `X-MTC-Signature` |
| `email` | heslo SMTP | `url` smtps:// / smtp://, `mail_from`, `mail_to` | STARTTLS povinně |
| `telegram` | token bota | `chat_id`, volitelně `thread_id`, `url` vlastního Bot API | `sendMessage`, prostý text, nejvýš 4000 znaků |
| `slack` | celá adresa webhooku | – | `{"text": …}`, znaky `& < >` jako entity; stejný formát berou Mattermost a Rocket.Chat |

U Telegramu a Slacku je tajemství součástí adresy: chyba odeslání se proto hlásí jen se stavem a popisem od
služby (`_secret_post`), adresa se do logu nedostane. Controller se na tyto služby připojuje jen tehdy, když
provozovatel cíl sám nastaví. Zkouška: `mtc-admin notify-test NÁZEV`.

## Uspořádání rozhraní (makety 24–28)

- **Levý pruh s popisky** (ikona + název, pod 1100 px jen ikony): Přehled, Mapa, Zařízení, Porty, Spoje, Klienti,
  Provoz, Firewall | Upozornění, Nastavení. Nabídka „Správa“ v záhlaví zanikla.
- **Provoz** a **Upozornění** vznikly rozdělením Aktivity. Sdílejí jeden blok stránky (`view-activity`), každá
  sekce ukazuje své záložky: Provoz = Provoz + Dostupnost, Upozornění = Alerty + Časová osa + Změny + Audit
  (`VIEW_DOM`, `SUBTABS.traffic` / `SUBTABS.alerts`).
- **Firewall** je vlastní sekce (`view-firewall`) se záložkami „Pravidla mezi zónami“ (zóny, matice a pravidla
  ke čtení) a „Přehled a kontrola“ (viz níže). Úpravy (výjimky mezi zónami, přesměrování portů, blokování) jsou
  v plánu níže.
- **Nastavení na jednom místě**: boční menu se skupinami Lokalita / Dohled / Údržba / Controller a hledáním.
  Dřívější sekce Lokality, Uživatelé, Zálohy a karty Systému jsou panely nastavení; položky provozovatele vidí
  jen superadmin (`SET_SUPER`). „Upozornění a notifikace“ spojuje cíle notifikací, slučování incidentů
  a servisní okna. Panely bez vazby na lokalitu se načtou i bez vybrané lokality (`SUB_GLOBAL`).
- **Staré odkazy fungují dál**: `showView("users")`, `openSub("activity", "flow")`, `openSub("settings", "fw")`
  a uložené volby se převedou na nové místo (`VIEW_OLD`, `ACT_OLD`).
- Zatím ne: sloučení Portů a Spojů pod Zařízení a jeden seznam ostatních zařízení (maketa 24) – čeká na rozhodnutí.

- **Panel zařízení (prosinec 2026, na přání uživatele zeštíhlený):** hned pod jménem a modelem tři záložky –
  *Přehled* (stav zařízení, proužek portů, u AP rádia; tlačítka „Porty – nastavení a podrobnosti →“ a
  „Nastavení Wi-Fi →“), *Řízení* (aktualizace a záloha, obecné údaje, převzetí a řízení, moduly) a *Změny*.
  Méně časté akce (časová osa, záloha, restart, nástroje, diagnostika a logy, akce ze seznamu zařízení) jsou
  v ⋯ vedle jména. Klik na port v panelu otevře sekci Porty s tímto zařízením a portem (`jumpPorts`) – tam se
  porty nastavují. Přepnutí sekce v levém menu panel zavře. Diagnostika a logy jsou zatím dostupné z ⋯;
  přesunou se do vlastní levé sekce pro všechna zařízení s filtry (maketa). Původní záložka Porty v panelu
  (pohledy, tabulka, graf, editor) je skrytá – editor portu je společný se sekcí Porty; zbytek se odstraní,
  až se nový panel osvědčí. Proužek portů v panelu má stejné rozložení jako schéma v sekci Porty (`pmGrid`:
  sudé nahoře, liché dole, SFP zvlášť); dlaždice se zvětšují podle šířky (container query, `--pm-cols`).
- **Logy a diagnostika (levá sekce, makety 32–33):** záložky Logy, Nálezy, Rozhraní a VLAN, Nástroje pro všechna
  zařízení lokality. Logy: `GET /sites/{s}/logs` (filtry zařízení, úroveň err/warn/info ze syslog severity,
  téma odvozené z témat RouterOS a textu – přihlášení, rozhraní a linky, DHCP, Wi-Fi, firewall, systém;
  text, `until` z časové osy, stránkování `before`), počty pro filtry za 24 h, `axis=1` = chyby a varování
  pro jednotnou osu. Opakované řádky (stejné zařízení a text za sebou) se v UI slučují, „Živě“ obnovuje
  po 15 s, export CSV z načtených řádků, zařízení bez logů jdou jedním tlačítkem zapnout (chyby a varování).
  Nálezy = stejný panel jako Nastavení → Zabezpečení (přesouvá se mezi sekcemi). Rozhraní a VLAN = porty se
  zdravím ≠ ok z `/sites/{s}/ports` a nálezy `analysis.analyze_vlan` všech zařízení (`GET /sites/{s}/diag`).
  Nástroje = ping a traceroute z vybraného zařízení (stejný endpoint jako v panelu). Panel zařízení: ⋯ →
  Logy a diagnostika otevře sekci s předvybraným zařízením; „Diagnostika zařízení“ zůstává v panelu.
- **Jednotná časová osa (`timeAxis`):** mapa, Porty i Rozbor připojení mají stejnou svislou osu se stejným
  měřítkem (24 px na hodinu) a bez voleb období. Nahoře je teď; tažením, kolečkem nebo klikem se posouvá do
  minulosti (mapa a porty až 30 dní, rozbor klienta 7 dní) a čas pod čarou ukazuje tehdejší stav. Události se
  dočítají po dnech (`/timeline?hours=24&back=N`), klik na čas nahoře vrací na teď. Grafy v rozboru se podle
  polohy osy samy rozšíří z 24 h na 48 h a 7 dní.
- **Klienti → Rozbor připojení:** filtry a seznam klientů jdou skrýt ouškem na pravé hraně sloupce (pamatuje se
  v prohlížeči). Tažení nahoru/dolů po časové ose posouvá kurzor času (`cvCursor`): svislá čára s časem a hodnotami
  ve všech grafech rozboru, zvýrazněná nejbližší událost v záznamu; klik na TEĎ kurzor zruší. Ouška pro skrytí
  panelů mají všude stejnou velikost (22 × 28 px). Karta klienta → Provoz kreslí stejné čárové grafy (`cvChart`).
- **Klient z tabulky portů:** MAC a IP v tabulce portů vedou do sekce Klienti na kartu klienta (`jumpClient`).
  Karta ukazuje stav leasu (`GET …/clients/{mac}/dhcp` → `lease`: rezervace, address-listy, známé listy
  z firewallu a leasů) a dovolí zaškrtnout „Fix – pevná IP“ a doplnit address-listy pro firewall. Obojí je
  vlastnost leasu na DHCP serveru (`leases.plan`, commit-confirm, audit jako u editoru leasu); listy na leasu
  RouterOS umí jen u statického leasu, proto bez „Fix“ nejdou.

### Česání duplicit (makety 34–36)

Pravidlo: každé nastavení má jedno místo; jinde smí být jen odkaz. Cílové menu
Sledovat / Řešit / Chránit / Nastavit.

- **Panel zařízení** má tři záložky jako UniFi: *Přehled* (stav, rychlé akce a
  „chce pozornost“ – nálezy zabezpečení a chyby z logu za 24 h s odkazem),
  *Statistiky a historie* (provoz uplinku 24 h, poslední chyby z logu, zálohy a
  plány, historie změn), *Nastavení* (obecné, skupiny, správa zařízení, funkce,
  akce). Převzetí do řízení a výjimky jsou v samostatném okně „Řízení zařízení“
  – průvodce nepatří do bočního panelu. Akce v Nastavení jsou tytéž co v ⋯,
  nebezpečné dole červeně.
- **Nastavení** obsahuje jen věci lokality (sítě, Wi-Fi, internet, zálohy,
  aktualizace, logy a data, čas a DNS), upozornění a controller. Odešly:
  zabezpečení → Firewall (záložka Zabezpečení), profily portů → sekce na stránce
  Nastavení → Sítě a DHCP (patří k sítím, ne k jednomu portu), přidání a příprava zařízení → Zařízení → Přidat zařízení,
  nálezy z Logů → Zabezpečení. Čtení dat a uchování dat jsou sloučené v
  „Logy a data“, NTP sledovaných zařízení je karta v „Čas a DNS“.
- **Řízené / sledované** se ukazuje puntíkem (v seznamu, v záhlaví panelu i na kartě v mapě – `controlled` u uzlu) u jména zařízení (plný = controller
  nastavuje, kroužek = jen čte) a filtrem Správa; stránka Sítě místo štítku za každé
  zařízení ukazuje jen dva počty s odkazem do Zařízení – stovky zařízení by byla stěna.
- **Sítě** jsou seznam s úpravou vpravo (jméno, VLAN, účel, podsíť, brána, DNS). Změny
  sítí i voleb trunků se sbírají v prohlížeči (stav nová / upraveno / smaže se) a na
  zařízení jdou najednou lištou „Použít“ – jedním `PUT /intent`, stejně jako dřív
  „Uložit a nasadit“. Zahodit = znovu načíst záměr ze serveru.

### Zařízení: Přidat a Aktualizace (maketa 38)

Zařízení mají záložky Seznam · Přidat · Aktualizace · Cizí · Nespravované; počty na
záložkách = čekající na schválení a zařízení s dostupnou aktualizací.

- **Přidat** je jedna stránka: čekající na schválení (Adoptovat… / Zahodit), tři cesty
  (nový kus z krabice = příprava portů a výchozí konfigurace podle role, běžící MikroTik =
  příkaz pro terminál, cizí zařízení jen pro čtení), připravená zařízení, výchozí
  konfigurace a hesla ze štítků a **Našlo se v síti** – nespravovaní sousedé z topologie
  (MikroTik → příkaz, Ubiquiti → přidání jen pro čtení). Nic se nepřidá samo.
- **Aktualizace**: souhrn (k aktualizaci, aktuální, různé verze, poslední úloha), postupná
  aktualizace od konce sítě, plán a úlohy. Nastavení → Aktualizace drží jen pravidla
  (automaticky v servisním okně, odklad nové verze) s odkazem sem.
- **Záloha před aktualizací** (výchozí zapnuto, i u automatických a plánovaných): krok
  nejdřív vyžádá zálohu konfigurace (`backup_at = NULL`, stáhne ji worker) a čeká ve stavu
  `backup`; když se do 10 min nestáhne nebo worker zapíše chybu, úloha se zastaví a zařízení
  se neaktualizuje. Zařízení s vypnutými zálohami se nezálohuje (v úloze „bez zálohy“).
- U kandidátů je kanál RouterOS (`update.channel`); long-term je zvýrazněný.

### Karta klienta jen s informacemi

Boční karta klienta drží jen údaje a nastavení klienta (jméno, ikona, skupiny, pevná IP,
address-listy). Grafy a časové osy mají jedno místo jako v UniFi: **Klienti → Rozbor
připojení** (signál, roaming, AP, cesta do internetu, záznam připojení a toky na posuvné ose)
a **Provoz** s filtrem na klienta. Karta na ně vede dvěma tlačítky; Přehled, roaming a porty
otevírají rovnou Rozbor. Dřívější záložky karty Provoz a Wi-Fi časová osa zmizely
(API `/wifi/journey` zůstává).

### Provoz: zařízení, porty a filtry (maketa 37)

Sekce Provoz má rozložení jako Logy: vlevo filtry, vedle jednotná časová osa, uprostřed
graf, tabulka portů a karty z toků, vpravo vybraný port. Volby 1 h / 24 h / 7 d / 30 d
zmizely – úsek je 24 h končících časem osy (živě = teď), tažením v grafu se vybere užší.

- **Data portů** (`portstats.py`, `GET /sites/{s}/port-traffic`, `…/port-traffic/port`)
  jsou z čítačů rozhraní, které se čtou s inventurou: do 48 h z 5min vzorků
  (`interface_sample`), starší úsek z hodinových agregací. Nic nového se neukládá.
- **Role portu**: `wan` (DHCP klient / výchozí routa / seznam WAN), `uplink` (STP root
  port nebo soused = řízený router), `infra` (soused switch/router z MNDP/LLDP), `ap`,
  `client`, `none`. Stažení je směr k připojenému zařízení; u WAN a uplinku dovnitř (rx).
- **Hrany** pro graf a součty: WAN brány; zařízení bez vybrané brány svým uplinkem, a to
  jen když jeho nadřazené zařízení není také vybrané – provoz přes dva switche se tak
  nepočítá dvakrát. Řada je průměr dílu z bajtů (součet špiček by lhal).
- **Výběr zařízení** jde na server (porty i toky); typ portu, VLAN, stav a směr filtrují
  tabulku v prohlížeči. Toky (`/traffic?dev=`) se filtrují na klienty vybraných zařízení,
  dokud ve výběru není brána (přes ni jde všechno).
- **Kdo port vytěžuje**: klienti viděni na portu v úseku, objem z `flow_5min` brány podle
  IP; bez sběru toků jen seznam klientů.
- **Vytížený port** (`portstats.util_rows`, alert `port_util_high`): port souvisle nad
  `port_util_pct` % rychlosti linky (průměr každého 5min vzorku) déle než `port_util_min`
  minut. Prahy jsou v Hlídání provozu lokality (`site.flow_watch`, výchozí 80 % / 10 min),
  přepočet pro alerty nejvýš jednou za 2 minuty. Funguje i bez sběru toků.
- **Zjištění z provozu** mají jedno místo: Firewall → Zabezpečení (`GET /flow-findings`);
  Provoz ukazuje jen počet s odkazem. Sloupce tabulky portů jdou skrýt (pamatuje prohlížeč).

## Firewall: úprava pravidel mezi zónami (řízená brána)

Jen na bráně, kterou controller řídí (převzetí v roli Brána); jinde zůstává matice jen ke čtení.
API `GET/PUT /tenants/{t}/sites/{s}/zone-policy`, v rozhraní Firewall → Pravidla mezi zónami → „Kdo smí kam“
(dialog buňky podle makety 26).

- **Uložení**: úpravy buněk jsou v nastavení brány (`site_policy gateway`, klíč `policy`: `"ZDROJ>CÍL"` →
  `{action, exceptions[{src, dst, service, note}]}`); formulář WAN/DHCP je nemaže. Buňka bez úpravy má výchozí
  stav (`gwcfg.default_policies`: každá zóna do internetu, MGMT a LAN i do ostatních zón, zbytek zakázáno).
  Buňky ze zóny WAN se v matici nenastavují – spojení z internetu jdou přes přesměrování portů.
- **Na bráně** (`fwmatrix.pair_lines`): buňka bez výjimek = jedno pravidlo ve `forward` (zakázaná bez výjimek
  nemá žádné – platí výchozí zákaz). Buňka s výjimkami = `jump` ve `forward` (podle seznamů rozhraní obou zón) do
  vlastního řetězce `mtc-ZDROJ-CÍL`; v něm výjimky s opačnou akcí v pořadí z rozhraní a na konci výchozí akce
  buňky – řetězec vždy rozhodne sám, `return` se nepoužívá. Každý směr má vlastní řetězec. Řetězce jsou až za
  výchozím zákazem forward (pořadí ve forward se jimi nemění). Poznámka výjimky zůstává jen v controlleru.
- **Služby výjimek**: předvolby (`SERVICE_PRESETS`: web, tisk, DNS, NTP, SSH, RDP, SMB, pošta, ICMP, cokoli) nebo
  vlastní `tcp:8080`, `udp:5000-5100`. Odkud / kam = IPv4 adresa nebo síť, prázdné = celá zóna. Výjimka bez
  podmínky se odmítne (to je změna výchozí akce).
- **Nasazení**: uložení zapíše audit `firewall.zone_cell` (před / po) a hned spustí sladění brány (`autoapply`) –
  plán s automatickým návratem (`CONFIRM_MINUTES`), technik bez práva schvalovat vytvoří jen plán ke schválení.
  `preview` vrátí změny, příkazy a návrat bez uložení.
- **Sladění** (`gwcfg.reconcile`): dvojice se porovná podle podpisu (`pair_signature` z modelu proti
  `rows_signature` z inventury – pravidlo ve forward + pravidla řetězce v pořadí). Jen změna akce bez řetězců =
  `set action=`; jinak se celá dvojice vymění (staré pravidlo a řetězec pryč, nový řetězec, skok před výchozí
  zákaz). Návrat vrátí původní pravidla z inventury v původním pořadí. Ruční pravidla v řetězci `mtc-…` bez
  komentáře `mtc-fw:` se při výměně smažou a návrat je nevrací.
- **Zpětná kontrola**: matice zón z `firewall.analyze` (skoky se procházejí) ukazuje po nasazení totéž – test
  `test_zone_exceptions_render_and_read_back`.
- **Neověřeno na skutečné bráně** – zkoušet jen na testovacím MikroTiku.
- Proti maketě 26 zatím chybí: fronta více změn najednou („Přidat ke změnám“), výběr cíle ze seznamu klientů
  a zařízení, počet zahozených pokusů za 24 h.

## Firewall: přehled a kontrola (`fwcheck.py`)

Jen čte z inventury brány (`fwcheck.SECTIONS`); na zařízení nic neposílá a nic nemění, proto nezapisuje audit.
API `GET /tenants/{t}/devices/{id}/fwcheck` (nálezy) a `POST` tamtéž (zkouška spojení).

- **Nálezy** (`check`): služba brány otevřená z internetu, přesměrování portu otevřené celému internetu,
  rizikové porty (`RISKY`), povolený průchod nebo vstup z WAN bez omezení, chybí povolení navázaných spojení,
  chybí zahazování neplatných, chybí zóny, pravidlo zastíněné dřívějším, pravidlo bez provozu, pravidla mimo
  správu controlleru. Každý nález nese číslo pravidla; rozhraní na něj skočí a zvýrazní ho.
- **Co je vidět z internetu** (`_exposed`): přesměrování portů a služby brány dosažitelné z WAN, s cílem
  a omezením zdroje.
- **Zkouška „prošlo by to?“** (`trace`): projde pravidla v pořadí, jak je čte RouterOS (dst-nat, pak `forward`
  nebo `input`, skoky do vlastních řetězců), a vrátí výsledek, rozhodující pravidlo a kroky. Podmínku, kterou
  z inventury vyhodnotit nejde (stav spojení, address list plněný za běhu, layer7…), označí jako „možná“
  a výsledek pak není jistý – říká to výslovně, nehádá.
- **Meze:** počitadla pravidel jsou od posledního startu brány, takže „bez provozu“ se hlásí až po 7 dnech
  běhu (`uptime_days`). Firewall je pomalá sekce inventury – ruční změna ve WinBoxu se projeví až po dalším
  čtení. Zkouška je model, ne měření: neposílá žádný paket.
- Proti maketě 28 zatím chybí: zásahy za 24 hodin, „Převzít“ ruční pravidla a surový výpis pravidla z RouterOS.

## Linky a směrování brány (`wanconf.py`)

Krok 1 záložní linky: jen čtení z inventury brány, na zařízení se nic neposílá. API
`GET /tenants/{t}/sites/{s}/wan`, zobrazení v Nastavení → Internet („Jak brána vybírá linku“).

- **Nové sekce inventury**: `routes_static` (statické trasy – `?dynamic=false`, připojené sítě a BGP se nečtou),
  `routing_tables`, `routing_rules`, `fw_mangle`, `pppoe_client`, `dhcp_client_tables` / `pppoe_client_tables`
  (`default-route-tables` zvlášť – starší v7 pole nezná), `netwatch`; `routes_default` navíc `check-gateway`,
  `scope`, `target-scope`, `dns` navíc `dynamic-servers`. Směrování a mangle jsou pomalé sekce (`SLOW`, jednou za
  hodinu), Netwatch a stav linek se čtou při každé inventuře.
- **Skripty Netwatch se neukládají** – může v nich být token nebo heslo. `inventory._netwatch_scripts` je při čtení
  nahradí seznamem, čeho se týkají (`route`, `flush`, `interface`, `firewall`, `notify`, `log`, `script`).
- **Linky**: rozhraní výchozí trasy (v jakékoli tabulce), DHCP klient s výchozí trasou, PPPoE klient, člen seznamu
  rozhraní WAN. Rozhraní trasy z `immediate-gw`, jména rozhraní v `gateway`, připojené sítě nebo rekurzivně přes
  statickou trasu k bráně (rekurzivní hlídání přes vzdálený cíl).
- **Způsob výběru** (`mode`): `single`, `failover` (různé vzdálenosti), `balance` (stejná vzdálenost nebo PCC),
  `none`. **Hlídání** linky: `recursive` (vzdálený cíl s check-gateway), `netwatch` (sonda držená na lince, jejíž
  skript přepíná), `gateway` (check-gateway jen na bránu poskytovatele), `link` (jen stav rozhraní).
- **Sonda je držená na lince**, když má `src-address` z linky, cíl v připojené síti, trasu /32 přes linku nebo
  routovací pravidlo podle cíle. Jinak měří tou linkou, která je zrovna aktivní – po přepnutí by se hlavní linka
  „uzdravila“ sama.
- **Kdo jde kudy** (`policies`): routovací pravidla a značky `mark-routing` → tabulka → pořadí linek v ní
  a co se stane při výpadku (`lookup` = hlavní tabulka, `lookup-only-in-table` = jen záloha v tabulce). Značka
  z mangle má ve v7 přednost před pravidly a připojenými sítěmi; bez pravidla `lookup-only-in-table` podle značky
  spadne provoz do hlavní tabulky.
- **Nálezy**: záloha bez hlídání internetu, hlídání jen brány poskytovatele, sonda přepíná, ale není držená na
  lince, linka bez maškarády, dělení zátěže, tabulka chybí / bez fib / bez výchozí trasy / bez zálohy, provoz
  z tabulky do vnitřních sítí odchází do internetu, FastTrack obchází značky z mangle, přesměrované porty na
  neaktivní lince bez značky spojení (odpovědi odejdou aktivní linkou), DNS jen od jednoho poskytovatele, cíl sondy
  je DNS router, linka mimo provoz.
- **Aby nebyly plané nálezy**: sonda na cíl ve vnitřní síti (server, tiskárna) se nebere jako hlídání linky;
  značka jen pro vyjmenované cíle (`dst-address-list`) se vnitřních sítí netýká; jediná linka s neveřejnou adresou
  bez maškarády je jen varování (může být směrovaná, NAT dělá router poskytovatele).
- **Meze**: dynamické trasy kromě výchozích se nečtou; rozhraní za VLAN/bondem se ukazuje jménem rozhraní; IPv6
  zatím ne. Ověřeno jen testy nad vzorovými konfiguracemi, **ne na skutečné bráně se dvěma linkami**.

## Více linek podle scénáře (`wanscen.py`, makety 41–43)

Nastavení → Internet pod rozborem „Jak brána vybírá linku“. Zatím scénáře **A** (hlavní + záloha, 2–3 linky
v pořadí), **B** (rozložení zátěže, 2–4 linky s vahami + 1 záloha) a **C** (sítě podle linek, s volbou
„jinou linkou / počkat“); k nim servery s pevnou linkou (odpovědi stejnou linkou, odchozí porty jen pevnou,
při výpadku počkat / jinou linkou). D–G z makety 41 přijdou později – v UI nejsou.

- Konfigurace scénáře je v `site_policy` (modul `wan`, RLS jako ostatní politiky): `config` + `original`
  (stav DHCP/PPPoE klientů a DNS před prvním nasazením – z něj návrat). Žádná nová tabulka.
- Rozhoduje **brána sama**: tabulky `mtc-wanN` (výchozí trasa linky, pod ní ostatní jako záloha; `mtc-wanNs`
  bez zálohy pro „počkat“), v hlavní tabulce linky podle pořadí. Netwatch ICMP na cíle vyhrazené lince
  (trasa /32 přes linku + blackhole 250 – sonda nikdy neměří jinou linkou), skript `mtc-wan` z plánovače
  každých 10 s: linka s všemi sondami dole → vypne trasy `mtc-wan wanN dflt`, zruší spojení přeložená na její
  adresu a se značkou linky, log `mtc-wan: wanN down`; zpět po `back` s odpovídání (`up`). Stav = vypnuté trasy,
  přežije restart. DHCP klient linky: `add-default-route=no` + skript, který mění bránu tras `mtc-wan`.
- B a servery: značka spojení podle vstupní linky, PCC (`src-address` / `both-addresses-and-ports`) s vahami
  jen pro sítě v rozložení, značka směrování jen ven z vnitřních sítí (ne na adresy brány); FastTrack vynechá
  označená spojení (pravidlo před fasttrack). C: pravidla `src → tabulka linky`, vnitřní cíle v main.
- Blokace (controller nic nepřepisuje): vlastní mangle se značkami/PCC, vlastní pravidla a trasy v jiných
  tabulkách, sondy Netwatch se skripty, vlastní skript DHCP klienta, RouterOS < 7.12. Ruční výchozí trasy
  v main se vypnou s komentářem `mtc-wan-off …`, návrat je zapne.
- Změna = plán `wan` (MANAGE, schválení, commit-confirm 5 min). Návrat nasazení = úklid všeho `mtc-wan`;
  odebrání scénáře je plán, jehož návrat scénář nasadí znovu. „Vyzkoušet přepnutí“ = plán bez návratu, který
  linku vypne jako při výpadku – vrátí ji skript sám, až sondy vydrží odpovídat.
- Skript DHCP klienta se do inventury neukládá (jen `has_script` / `mtc_script`).
- Doplňky D–G (k A, B i C, v konfiguraci `saver`, `inbound`, `services`, `vpn`):
  - **D úsporná záloha**: přes záložní linku jen vybrané sítě (filtr forward `reject` nových spojení ostatních
    na `out-interface` zálohy, seznam `mtc-wan-saver`), volitelně fronta `mtc-wan-saver` s limitem a výjimkou
    z FastTracku. Provoz brány (správa, tunel ke controlleru) se neomezuje. Měsíční limit dat zatím ne.
  - **E příchozí jinou linkou**: dstnat na lince (`mtc-wan prichozi`), odpověď stejnou linkou díky značce vstupu.
    Upozorní na neveřejnou adresu linky (CGNAT); hairpin NAT zatím ne.
  - **F služby podle linky**: seznamy `mtc-wan-fN` (adresy, podsítě, domény – překládá brána) → značka spojení
    linky (bez zálohy = přísná tabulka). U C mají značky přednost před pravidly sítí (`mtc-wan znacka`).
  - **G VPN přes obě linky**: 2–3 existující tunely WireGuard (inventura `wg` – jen jméno a port, žádné klíče);
    transport tunelu jen svou linkou (output mangle podle `src-port` = listen-port → přísná tabulka linky),
    trasy do centrály přes tunely podle pořadí (`mtc-wan vpnN dflt`), sonda na druhý konec tunelu, přepíná stejný
    skript `mtc-wan`. Sítě centrály jsou v `mtc-wan-lan` (nedělí se do internetu). Centrálu controller nenastavuje.
- **Neověřeno na skutečné bráně s více linkami** (LTE jako brána trasy, chování značky směrování bez trasy
  v přísné tabulce, `:timestamp`, výkon bez FastTracku). Zkoušet jen na testovacím MikroTiku. Kontrola
  v konfiguraci po změně (planverify) pro `wan` zatím není.

## VPN pro klienty – WireGuard (`vpn.py`, maketa 44)

Nastavení → VPN, jen na řízené bráně (controller spravuje její firewall). Migrace 0066: `vpn_server`,
`vpn_client` (RLS + FORCE, kontrola 32).

- **Server** = rozhraní `wg-<zkratka>` s vlastním portem, poolem adres (neveřejná /16–/29, bez překryvu se sítěmi
  lokality a jinými servery), MTU, DNS a adresou pro připojení (DDNS / veřejná IP – controller se tam nepřipojuje).
  Název serveru = zóna firewallu `VPN-<ZKRATKA>`. Servery jsou část modelu brány (`gwcfg`): rozhraní (klíč serveru
  vznikne na bráně – `private-key` se nikdy nečte, inventura `wg` má jen veřejný klíč), adresa `.1` z poolu, člen
  zóny, pravidlo vstupu `mtc-fw: wireguard wg-…` (UDP port), úprava MSS `mtc-fw: mss wg-…`, volitelně pool do
  `mtc-admin` (správa brány). Zóna VPN nemá provoz uvnitř zóny (klienti na sebe nevidí); výchozí matice: do
  internetu ano, do vnitřních zón ne. Zrušení serveru jde jen bez klientů; sladění pak uklidí rozhraní, peery,
  seznamy adres a pravidla (návrat vrátí rozhraní s novým klíčem – klienti by potřebovali novou konfiguraci).
- **Klient** = peer s veřejným klíčem, PSK a adresou /32 z poolu; komentář `mtc-vpn <id>`. Automaticky v seznamech
  adres `wg-<server>-<klient>` a `wg-<server>`. Výjimky v matici zón umí zdroj/cíl `list:<jméno>`
  (`src-address-list` / `dst-address-list`) – pravidlo pro jednoho klienta nebo celý server.
- **Klíče**: soukromý klíč a PSK vznikají v prohlížeči (`static/wgkit.js`: X25519 podle TweetNaCl, QR podle qr.py do
  verze 17). Controller dostane veřejný klíč a PSK; PSK je v DB jen šifrovaný (`SecretBox`, kontext
  `vpn_client:<id>:psk`) a ve skriptu plánu je token `__MTC_WGPSK_<id>__`, dosazený až při doručení na bránu
  (`services`, modul `vpn`). PSK zrušeného klienta se po dni smaže (do té doby kvůli návratu zrušení).
  Konfiguraci controller znovu ukázat neumí – ztracená = nový klient.
- **Sítě v konfiguraci klienta** (AllowedIPs) = přesně kam smí podle matice (výchozí stav + úpravy + výjimky pro
  klienta / server / pool) plus pool; „veškerý provoz“ = 0.0.0.0/0. Uloží se ke klientovi; když se matice nebo sítě
  změní, přehled ukáže „zastaralá konfigurace“ (nová = nový klíč).
- **Platnost**: plánovač na bráně (`mtc-vpn-<id>`) peer k datu vypne sám, i bez controlleru.
- **Zrušení** jednoho klienta nebo všech zařízení člověka = jeden plán (MANAGE, pojistka); návrat je vrátí.
- **Stav** z inventury `wg_peers` (bez PSK): poslední handshake, odkud (current-endpoint), přenos.
- **Služby brány podle serveru**: DNS a čas brány (vstup UDP 53/123, TCP 53 ze zóny), ping brány (zákaz před
  `mtc-fw: input ICMP`), správa (pool do `mtc-admin`). Zóny VPN nemají obecná pravidla služeb ze `_zone_rules`.
  VPN provoz je vyjmutý z FastTracku (`mtc-fw: bez fasttrack wg-…`), aby platil limit rychlosti klienta (fronta).
- **Limit rychlosti klienta** = `/queue simple` na jeho /32; **obvyklá doba** (dny, od–do): u volby „nepustit“ skok
  ve forward (před FastTrackem) do řetězce `mtc-vpn-h-<id>` – v době `return`, jinak `drop`; bez volby jen
  podezření „mimo dobu“. Úprava klienta vymění jen doplňky (plánovač, fronta, řetězec), peer zůstává.
- **Jednorázový odkaz** (migrace 0067, `vpn_invite`): odkaz `https://<checkin>/vpn/i/<token>` platí 24 h a jednou,
  k tomu 6místný ověřovací kód (správce ho řekne jinou cestou). V DB jen otisky tokenu a kódu. Stránka je na
  **check-in hostname** (z internetu – nová veřejná cesta `/vpn/`: nginx bez access logu, přísnější limit,
  aplikace: CSP `default-src 'none'`, jen `invite.html`, `invite.js`, `wgkit.js`). Klíč a PSK vzniknou v prohlížeči
  zaměstnance; špatný kód se počítá (zápis se potvrdí před chybou), 5× = odkaz neplatí. Plán schválí autor pozvánky
  (pozvánka = jeho souhlas). Jazyk stránky podle prohlížeče (`Accept-Language`, první jazyk, který controller
  umí, jinak angličtina): server vloží jen texty stránky jako `<script type="application/json">` (CSP ho nespouští),
  `invite.js` přeloží text stránky; chyby serveru se překládají stejně.
- **Nová konfigurace** (zastaralá, ztracená): klient s `replaces` (odkazem i na místě) – starý klient se zruší sám,
  až se nový poprvé připojí, nejdéle za 7 dní (`vpnwatch`, plán bez uživatele). Hromadně „Poslat všem zastaralým“.
- **Historie připojení** (`vpn_session`, 90 dní, pak se maže – údaje o poloze, GDPR): z inventury `wg_peers`
  (handshake mladší 3 min = připojen; nové připojení = jiná adresa nebo mezera 10 min), země a AS z geoip.
- **Hlídání zneužití** (`vpnwatch`, každý tick workeru): dvě místa najednou (víc adres během 10 min v historii, nebo
  log brány `mtc-vpn: dve mista` ze skriptu `mtc-vpn-watch` – každých 30 s porovnává adresy peerů, 6 změn za 10 min =
  podezření a u serveru s reakcí „vypnout“ brána klíč vypne sama), nová země, klíč 60+ dní nepoužitý a odjinud, mimo
  obvyklou dobu, zjištění z provozu (`flow_finding`) z adresy klienta. Podezření = alert `vpn_misuse`, reakce
  serveru „vypnout“ = plán vypnout klíč; „Prověřeno“ podezření uzavře, „Znovu povolit“ klíč zapne. Skript na bráně
  má v komentáři otisk zdroje – sladění ho přepíše, když se změní reakce serverů.
- **Upozornění**: podezření (24 h), platnost končí do 3 dnů, klient 90 dní nepřipojen, pool z 90 % plný, server
  s klienty 7 dní bez spojení. WireGuard kopii od originálu nerozliší – když originál nejede, kopie vypadá jako on.
  Neověřeno na skutečné bráně.
- **Adresa pro připojení** (maketa 46, migrace 0068 `vpn_server.endpoint_mode`): DDNS přes IP Cloud brány / vlastní
  jméno DNS / veřejná IPv4. U DDNS sladění brány zapne `/ip cloud set ddns-enabled=yes` (návrat = původní stav, změna
  v náhledu říká, že brána pak mluví s cloud.mikrotik.com); jméno do konfigurace klienta bere controller z inventury
  (`cloud`: ddns-enabled, dns-name, public-address, status). Vypíná jen správce (tlačítko, jen když IP Cloud žádný
  server nepoužívá) – cloud mohl na bráně běžet už předtím. Veřejná adresa podle cloudu, která na bráně není =
  NAT před bránou (CGNAT / router poskytovatele).
- **Test portu zvenku** (jen na tlačítko, nejvýš jednou za 20 s, audit `vpn.port_test`): controller pošle na každou
  adresu brány 3 pakety UDP a přes REST čte čítač `packets` pravidla `mtc-fw: wireguard wg-…`. Cíle jen adresy brány
  (veřejné adresy linek z inventury, veřejná adresa podle IP Cloud, adresa pro připojení, pokud je jednou z nich) –
  jméno, které ukazuje jinam, se jen ohlásí, controller tam nic nepošle. Linky v CGNAT (100.64/10) se nezkouší.
  Když by controller posílal ze sítě lokality (zdrojová adresa v sítích lokality), výsledek se označí jako
  bezcenný. Čítač počítá i provoz skutečných klientů – „dorazilo“ se ořízne na 3.
- **E-mail klienta a pozvánka e-mailem**: `vpn_client.email`, odkaz jde přes e-mailový cíl notifikací (server
  může určit `mail_via`, jinak první). Ověřovací kód v e-mailu nikdy není – správce ho vidí a řekne jinou cestou.
  Výsledek odeslání u pozvánky (`mailed_at`, `mail_error`), audit `vpn.invite_mail`, chyba = alert `vpn_mail`.
- **Pravidelná výměna klíče** (volba u klienta, výchozí vypnuto, 30–730 dní, potřebuje e-mail): `vpn.rotate_due`
  (tick `vpnwatch`) vytvoří pozvánku s `replaces` (platí 72 h) a pošle ji e-mailem; nejdřív 7 dní po předchozí.
  Kód je u takové pozvánky zašifrovaný (SecretBox, kontext vázaný na pozvánku) a správce ho uvidí tlačítkem
  „Ukázat kód“ (audit `vpn.invite_code_show`, alert `vpn_rotate`). Starý klíč zanikne, až se klient připojí novým.
  Neověřeno na skutečné bráně ani s ostrým SMTP.
- **Dílek VPN na přehledu lokality** (`dash.vpn_tile`): připojení teď (handshake do 3 min) po serverech, podezření
  (24 h) a končící platnost; klik → Nastavení → VPN. Lokalita bez VPN serveru dílek nemá.
- **Provoz → VPN**: historie připojení v období (nejvýš 92 dní, data se drží 90) s filtrem serveru a klienta;
  „Stáhnout CSV“ = historie / audit změn VPN (`audit_log` s `vpn.*` pro lokalitu) / obojí. CSV skládá prohlížeč
  z odpovědi `POST …/vpn/export`, který se zapíše do auditu (`vpn.export`: kdo, období, filtr, počet řádků) –
  „odkud“ je údaj o poloze.

## Bezdrátový spoj bod–více bodů (PtMP) (`ptmp.py`, maketa 50, migrace 0069)

Rádio = `ref` (`ext:<uuid>` cizí zařízení airOS, `dev:<uuid>:<rozhraní>` rádio MikroTiku). `wradio` = režim zvolený
správcem (auto / ptp / ptmp_ap / ptmp_sta / wifi, u klienta jeho AP, po kolika minutách hlásit odpadlého klienta),
`wstation` = klienti vysílače: viděné (airOS každý dotaz v `extdev._store`, MikroTik krok `wlink.discover`) nebo
přiřazené ručně ze seznamu rádií lokality. Režim auto: airOS AP s víc stanicemi nebo v ap-ptmp, MikroTik rozhraní
se dvěma a více spoji se spravovanými klienty (wlink). Zvolený režim má přednost.

- Kanály cizích spojů (`extdev.build`) se porovnávají po vysílačích – klienti jednoho AP se už „neruší“.
- Mapa a Topologie (`extdev.placements`, `infra.place_ext`, `overlay_topology`): vysílač PtMP = jeden uzel
  (`xt.ptmp`), pod ním klienti (`xt.type = "sta"`) a za klientem spravovaná zařízení z jeho tabulky MAC adres.
- Upozornění `ptmp_lost` (klient vysílače teď není připojený a naposledy byl vidět před víc než `lost_min`;
  klient-MikroTik u vysílače-MikroTiku hlídá dál wlink) a `ptmp_wrong_ap` (klient s vybraným AP je u jiného).
- Rádia spojů (`ptmp.backbone`: strany wlink + zvolené ptp / ptmp_ap / ptmp_sta, `wifi` je vrací zpět) nejsou
  v plánu kanálů Wi-Fi, v optimalizaci (rfopt) ani v CAPsMANu – přeladění by spoje shodilo.

Neověřeno na skutečném PtMP (hlavně jak airOS v ap-ptmp hlásí víc stanic a registrace MikroTiku jako vysílače).

## WireGuard mezi lokalitami (`s2s.py`, maketa 48, migrace 0070)

Spoj dvou řízených bran (tabulka `s2s_link`, RLS, kontrola 35), jedna nebo dvě cesty. Cesta = tunel
`s2s-<slug>-a|b` na obou branách, síť /30 z 10.255.0.0/16 (strana A .1, B .2). Spoj je v modelu brány pod
klíčem `s2s` (None = model bez spojů, sladění je nechá být) a ve sladění (`s2s.reconcile`) za VPN servery.

- **Klíče** vznikají na branách při vytvoření rozhraní. Controller čte z inventury jen veřejný klíč protistrany,
  peer přibude při dalším sladění (spojení naskočí po druhém nasazení). PSK v první verzi není.
- **Adresa protistrany po cestě**: DDNS (jméno z inventury IP Cloud protistrany; sladění IP Cloud zapne jako u
  VPN serverů), jméno DNS, IP, nebo žádná – strana za CGNAT jen volá ven (udržování spojení vynucené 25 s).
  Skript `mtc-s2s-watch` (30 s) jméno přeloží a při změně přepíše `endpoint-address` sám; má-li cesta
  vybranou linku a brána nasazený scénář linek, drží pravidlo `/routing rule` dst /32 → `mtc-wanNs`.
- **Peer** má v komentáři otisk (klíč, sítě, adresa, port, udržování) – při změně se celý přenastaví.
- **Trasy** do sítí protistrany (sítě lokality z IPAM) po každé cestě, vzdálenost 1/2; `blackhole` 254
  jako pojistka, aby vnitřní provoz při výpadku obou cest neodtekl do internetu.
- **Hlídání**: rychlé = skript `mtc-s2s` (plánovač po `probe_s`) pinguje protistranu v tunelu, po `loss`
  ztrátách za sebou trasy cesty vypne, zapne po `back_s` s odpovídání; standardní = `check-gateway=ping`.
- **Firewall**: zóna `S2S-<SLUG>` (rozhraní tunelů; přístup řídí matice zón), vstup na port tunelu
  (`mtc-fw: s2s <iface>`), výjimka z NAT `place-before=0` (`s2s-local-<slug>` → `s2s-<slug>`), MSS clamp na
  zóně. Seznamy adres `s2s-<slug>`, `s2s-local-<slug>`, `s2s-all` se při změně sítí vymění celé.
- **Upozornění** `s2s_down` (žádná cesta bez handshake do 3 min) a `s2s_backup` (provoz po záložní cestě).
- Port spoje a VPN serveru se na jedné bráně hlídají navzájem.
- **Známá omezení**: strana, která jen přijímá (protistrana za CGNAT) a má víc linek, odpovídá výchozí
  trasou – přijímající linku nejde vybrat. Zrušená zóna S2S-… zůstane na bráně prázdná. Neověřeno na
  skutečných branách: `:resolve` a přepis endpointu, `/ping` ve skriptu po 1 s, `blackhole=yes`, pořadí
  NAT `place-before=0` vedle dynamických pravidel.

## IPsec k cizím protistranám (`ipsec.py`, maketa 49, migrace 0072)

Jedna sekce pro všechny tunely IPsec řízené brány lokality k cizím routerům, firewallům a cloudům (tabulka
`ipsec_tunnel`, RLS, kontrola 37). Model brány má klíč `ipsec` (None = model bez tunelů, sladění je nechá být);
`ipsec.reconcile` běží po serverech VPN a IPv6. Pro MikroTik ↔ MikroTik rozhraní odkazuje na WireGuard (výše).

- **Objekty**: profil IKE, návrh ESP, protistrana (peer), identita a jedna politika na pár sítí, vše `mtc-ipsec-<slug>`,
  komentář `mtc-ipsec <slug>`. IKEv2, IKEv1 main / aggressive; pasivně = navazuje jen protistrana. Komentář protistrany nese
  otisk celého tunelu; při rozdílu (nebo chybějící politice) se objekty tunelu smažou a vzniknou znovu. Návrat takové změny
  jen odebere nové objekty – tunel počká na další sladění (správa jde tunelem controlleru, kterého se politika nesmí
  dotknout: sítě protistrany se nesmí překrývat s poolem a adresou controlleru, sítěmi lokality, VPN pooly, sítěmi spojů
  WireGuard ani jinými tunely; nejvýš /8).
- **Volby** přesně podle RouterOS v7: fáze 1 jen AES-CBC / 3DES / DES, jeden hash, PRF, DH včetně x25519; fáze 2
  GCM / ChaCha20 / CBC / CTR…, návrh jen s AEAD dostane `auth-algorithms=""`, PFS bez x25519. Předvolby (moderní,
  kompatibilní, Azure, AWS, Fortigate, Cisco ASA) jen vyplní pole – výchozí nastavení dodavatele k ověření s protistranou.
  Slabé volby (DES, 3DES, MD5, SHA-1, MODP768/1024, Blowfish) a agresivní režim s PSK potřebují `allow_weak`; tunel pak
  nese varování.
- **Tajemství**: PSK (vygenerovaných 32 znaků nebo protistrany) a heslo XAuth jen přes `SecretBox` (kontext
  `ipsec_tunnel:<id>:psk|xauth`). Plán má tokeny `__MTC_IPSEC_PSK|XAUTH_<id>__`; `services` je dosadí až při doručení
  (`ipsec.fill_secrets`). API vrátí PSK jednou – po vygenerování nebo změně.
- **Certifikáty**: CA `mtc-ipsec-ca` a certifikát tunelu `mtc-ipsec-<slug>-g<N>` vzniknou a podepíšou se na bráně
  (klíče ji neopustí); obnova = nová generace N, starý certifikát se smaže až po přepnutí identity. CA protistrany
  (veřejné PEM, nikdy soukromý klíč, CA:TRUE) je v DB a nahraje se jako důvěryhodná (`/file add contents=` +
  `/certificate import name= trusted=yes`). Naše CA pro protistranu: `GET …/ipsec/ca` ji na požádání vyexportuje z brány.
- **Páry sítí** → politiky; pár může mít překlad (netmap, naše síť pod aliasem z 10.99.0.0/16 nebo zadaným, stejná
  maska): srcnat netmap nad výjimkou z NAT, dstnat netmap zpět, politika používá alias.
- **Firewall**: výjimka z NAT pro každý nepřekládaný pár `place-before=0`; `mtc-fw: ipsec <slug>` – input UDP 500/4500
  a ESP jen z adresního listu `ipsec-<slug>-peer` (adresa nebo jméno – RouterOS ho přeloží), forward accept
  s `ipsec-policy=in|out,ipsec` mezi `ipsec-<slug>-remote` a `-local` před FastTrackem; volitelně MSS clamp 1360.
- **Stav a upozornění**: inventura čte `/ip/ipsec/peer` (+ zvlášť `current-address`), `/policy` (`ph2-state`),
  `/active-peers` a `/certificate` – nikdy `installed-sa` (vypisuje klíče; `auth-key` / `enc-key` jsou i v seznamu pro
  vymazání). `ipsec_down` (kritické, když neběží žádný pár, varování, když jen některé), `ipsec_cert` (náš certifikát nebo
  CA protistrany do 30 dní). Příčinu selhání odhadne ze syslogu brány (`device_log`, téma ipsec, 2 h): návrh, ověření,
  ID, certifikát, selektory provozu, žádná odpověď.
- **Neověřeno** na skutečné bráně ani proti cizímu routeru: `/file add contents=` a `/certificate import name=`
  (kontrola příkazů proti slovníku zařízení plán zastaví, když je verze nezná), export naší CA přes REST, přesné texty
  v logu IPsec, předvolby proti skutečnému výchozímu nastavení Azure / AWS / Fortigate / Cisco ASA. Z makety se nestavělo:
  GRE / IPIP přes IPsec (směrování podle tras) a přepínač fragmentace IKE (profil RouterOS v7 ho nemá).

## Kontrola příkazů proti slovníku konzole (`cmdcheck.py`, migrace 0071)

Před schválením každého plánu (`plans.approve_plan` → `cmdcheck.gate`) a na tlačítko „Zkontrolovat příkazy“
v náhledu plánu se skript i návratový skript rozloží na příkazy (bloky `{ … }` rekurzivně, řetězce a `[ … ]`
jako jedno slovo). Příkaz začínající `/` se projde stromem `/console/inspect request=child` zařízení: cesta
(dir/path) → příkaz (cmd) → jména parametrů (arg). Strom se čte jen pro použité cesty a ukládá do `console_dict`
podle zařízení a verze RouterOS (RLS, kontrola 36). Výsledek je u plánu v `config_plan.cmd_check`.

- Režim (Nastavení → Stav systému, `system_setting` `cmdcheck`, jen provozovatel): `block` (výchozí) chyba
  zastaví schválení – audit `plan.check_failed` se zapíše dřív než výjimka; `warn` jen uloží; `off`.
- Nekontroluje hodnoty, `[find where …]`, obsah řetězců (`source=`), relativní příkazy ani záměr.
- Bez slovníku (zařízení neodpovídá, nic v mezipaměti) plán projde jako „nezkontrolováno“.
- Zdroj je jen vlastní zařízení – hotové výpisy (tikoci/restraml) se nestahují.
- Neověřeno na skutečném zařízení: tvar odpovědi REST `/console/inspect` a oprávnění účtu `mtc-ctl` k ní.

## IPv6 na WAN řízené brány (`ipv6gw.py`)

Nastavení brány má klíč `ipv6` (`mode` off / pd / static); bez klíče controller IPv6 na bráně nespravuje (starší
brány, dokud nastavení neuloží). Sítě mají `dhcp[vid].ipv6` (výchozí zapnuto). Formulář: zařízení → Řízení →
brána, blok IPv6 a sloupec IPv6 u sítí; WAN zůstává zamčená, IPv6 jde měnit za provozu.

- **pd**: `/ipv6 dhcp-client` na rozhraní linky (PPPoE / VLAN / port), `request=prefix` (volitelně i adresa),
  pool `mtc-v6` po /64; na ethernetové lince `accept-router-advertisements=yes` (výchozí trasa z RA).
- **static**: adresa linky, `::/0` přes bránu poskytovatele (link-local s `%rozhraní`), pool z přiděleného prefixu
  (/48–/64; víc sítí než /64 v prefixu = překážka).
- Sítě: `::1/64 from-pool=mtc-v6 advertise=yes` (SLAAC), `nd` výchozí `advertise-dns=yes`.
- Firewall IPv6 `fwmatrix.v6_lines` (i v bootstrapu): router jen ICMPv6, DHCPv6 klient, DNS/NTP z vnitřních zón,
  jinak zákaz (správa jen IPv4); forward podle akcí matice zón bez výjimek (ty mají adresy IPv4), uvnitř zóny
  povoleno, z WAN nic. Sladění porovná pořadí komentářů `mtc-fw: v6 …` a při rozdílu sadu vymění celou.
- Inventura: `ipsix_dhcp_client`, `ipsix_addresses` (rychlé), `ipsix_pools`, `ipsix_routes`, `ipsix_settings`,
  `ipsix_nd`, `ipsix_fw_filter` (pomalé).
- Neověřeno na skutečném zařízení a u českých poskytovatelů (PD přes PPPoE, `add-default-route` DHCPv6 klienta).
  Přesměrování portů a VPN pro IPv6 nejsou.

## Statické záznamy DNS a kontrola DNS v sítích (`dnsrec.py`, maketa 47)

Nastavení → Čas a DNS (u lokality s řízenou bránou). Záznamy A / CNAME jsou v `site_policy` (modul `dns_static`,
bez migrace) a jsou součást modelu brány (`gw.dns_records`): sladění přidá / změní / odebere záznamy s komentářem
`mtc-dns`; ruční záznamy (jiný komentář) ukáže a nechá být, stejný ruční záznam převezme jen změnou komentáře
(`find where … comment!="mtc-dns"`). Bez inventury `dns_static` (pomalá sekce) se nic neslaďuje; model bez klíče
`dns_records` (None) záznamy nechá být – nic nesmaže omylem. Otisk plánu (`switchcfg.basis`) obsahuje záznamy mtc-dns.

Kontrola: každá síť záměru (DNS v DHCP sítí brány z inventury `dhcp_networks`) a každý VPN server (`dns`, prázdné =
brána) – první DNS = adresa brány v té síti a firewall pouští DNS ze zóny (`mtc-fw: input sluzby <zóna>`, u VPN
`svc_dns`); navíc `allow-remote-requests`. Výsledek ok / veřejné DNS / jiný server / bez DHCP. Neshodu jde potvrdit
jako záměr (`ack`), upozornění `dns_mismatch` jen když lokalita záznamy má a upozornění nevypnula. Audit
`dns.records_save`, `dns.check_options`. Neověřeno na skutečné bráně (hlavně `find type=A` u záznamů bez typu).

## Revize bezpečnosti 3. 12. 2026

Nezávislá revize kódu (druhá relace) našla dvě střední a šest drobných slabin. Stav:

- **Průzkum sítě přes „Přidat cizí zařízení“ (střední) – opraveno.** Dřív šlo controller poslat na jakoukoli
  IP a port (`extdev.parse_address` vyřadil jen loopback apod.) – průzkum sítí, adresa controlleru, otisky
  certifikátů u zařízení jiných zákazníků přes tunely. Nově `extdev.check_site_address`: jen neveřejné adresy
  z vnitřních sítí lokality (`site_networks` = podsítě ze záměru + připojené sítě z inventury zařízení
  lokality, bez /31 a /32), nikdy rozsah tunelů ani adresa controlleru. Platí pro zkoušku, přidání, změnu
  přístupu i pravidelné dotazování (i dřív přidaná zařízení mimo sítě lokality hlásí chybu místo dotazu).
- **Klíč lokality + automatická adopce (střední) – opraveno.** Klíč lokality je ve výchozí konfiguraci každého
  připraveného zařízení (i v souborech pro Netinstall), takže trvale zapnutá automatická adopce pustila do
  správy (ve vzdáleném režimu i s účtem SSTP) kohokoli, kdo klíč získal. Nově (migrace 0061)
  `site.auto_adopt_until` – adopce se zapíná jen na 1–168 h a sama se zavře – a volitelně
  `site.auto_adopt_serials`: automaticky jen vyjmenovaná sériová čísla, ostatní čekají na člověka (audit
  `device.auto_adopt_skipped`). Lokality, které ji měly zapnutou, dostaly okno 24 h od aktualizace. UI při
  zapínání vysvětlí riziko. Výměna klíče lokality už byla (Nasazení → Vyměnit klíč).
- **Podvržený zdroj logů a NetFlow – opraveno pro vzdálený režim.** Koncentrátor má `rp-filter=strict`: paket
  z tunelu musí mít zdroj dosažitelný přes tentýž tunel, zařízení se nevydá za jiné. *Omezení:* koncentrátor
  s více linkami a asymetrickým směrováním by strict rozbil – takový koncentrátor nepodporujeme. V lokálním
  režimu (bez tunelů) může zdroj podvrhnout kdokoli v síti správy; řešení je oddělená síť správy.
- **Databázové testy v GitHub CI – opraveno.** CI instaluje PostgreSQL z Debianu, spouští celé testy dvakrát
  (pgwire i skutečný psycopg) a `tests/db/run.sh` (migrace tam a zpět, kontroly RLS). `MTC_REQUIRE_DB=1`
  zajistí, že se databázové testy v CI nepřeskočí potichu. Místní CI před každým commitem je spouštělo i dřív.
- **„Otevřít zařízení“ přes `http://` – opraveno:** HTTPS; jen u SwOS (HTTPS nemá) HTTP s upozorněním.
- **Zjištění, jestli e-mail v systému existuje (správce zákazníka při přidání uživatele) – zatím ne.**
  Odpověď prozradí, jestli účet už existuje (nový dostane dočasné heslo). Čisté řešení je pozvánka e-mailem
  s odkazem pro obě varianty; přijde s pozvánkami. Dopad je nízký (jen správce zákazníka, zapisuje se audit).
- **Zámek účtu po 5 chybách jde zneužít ke schválnému zamčení – vědomý kompromis.** Zvážit postupné zpomalování
  místo tvrdého zámku a počítání podle zdrojové adresy.
- **`role_binding` bez RLS – záměr** (přihlášení ji potřebuje dřív, než je znám zákazník); přístup jen přes
  služby, které filtrují podle zákazníka.

## Nouzový přístup a list nastavení (`mngport.py`, migrace 0075, maketa 50)

Po odříznutí core switchů 16. 12. 2026 chyběla cesta dovnitř, kterou žádná změna z controlleru nevezme, a papír, na
kterém je napsané, kde ta cesta je.

- **MNG port** – jeden port řízeného switche (`device_intent.mng_port`, uložený pod současným jménem portu stejně jako
  výjimky portů; NULL = žádný). `switchcfg.build` z něj udělá přístupový port v síti správy (`mng: true`, komentář portu
  v bridgi `mtc MNG`), ať výchozí nastavení lokality nebo soused na portu říká cokoli. Nemůže to být uplink ani člen
  LACP (blocker), nemůže mít výjimku ani být v bondu záměru (`intent.validate_device` odmítne) a přímé plány portů ho
  odmítnou (`plans.create_port_plan`, `create_ports_plan`); hromadná změna ho přeskočí a řekne to. Změnit jde jen přes
  `PUT …/devices/{id}/mng-port` (`mngport.set_port`, audit `device.mng_port`), které na řízeném zařízení změnu nasadí
  běžným sladěním s automatickým návratem. Změna ve WinBoxu je odchylka jako každá jiná: sladění navrhne vrácení. Jen
  pro switche – AP volný port nemá (dostaneš se k němu z MNG portu nadřazeného switche) a brána má svou zónu správy.
  U sledovaného zařízení se port jen uloží; postaví ho čistá konfigurace při převzetí.
- **MAC WinBox jen ze sítě správy** – čistá konfigurace každého řízeného switche a AP vytvoří interface list `mtc-mgmt`
  s rozhraním správy (bridge, nebo `vlan<id>-mgmt` nad ním) a nasměruje na něj `/tool mac-server mac-winbox`;
  MAC-Telnet zůstává vypnutý (`allowed-interface-list=none`). Objevování sousedů zůstává zapnuté, takže switch je
  z MNG portu vidět ve WinBoxu → Neighbors. Sladění přivede do stejného stavu i už řízená zařízení, jakmile má
  inventura sekci `mac_winbox` (sbírá se jednou za hodinu); tahle změna se nikdy neprovede bez schválení. Brána má dál
  vlastní pravidlo (`gwcfg`, zóna správy).
- **List nastavení** – `GET …/devices/{id}/sheet` (`mngport.sheet`): identita, adresa správy, uplink, MNG port, porty
  tak, jak jsou v poslední inventuře (sousední stejné nevyužité porty složené do jednoho řádku), sítě lokality,
  poslední změna z controlleru. Rozhraní ho vykreslí do tiskové oblasti a zavolá tisk prohlížeče; funguje i pro
  sledovaná zařízení. Neobsahuje žádná tajemství – list skončí přilepený v racku, takže na heslo správce jen odkazuje.

Neověřeno na skutečném hardwaru: MAC WinBox přes list `mtc-mgmt` na bridgi s VLAN filtrováním (styl bridge i styl
`vlan<id>-mgmt`) a MNG port na switch čipech CRS1xx/2xx.

## Nebezpečné změny (`danger.py`, maketa 51)

Uložit = nasadit je pohodlné, dokud jeden z kroků neodřízne switch. Krok, který to umí, je **nebezpečný**: v náhledu
červený a nikdy se nenasadí automaticky.

- **Co je nebezpečné** (switch a AP, rozhoduje `switchcfg.reconcile`, které vrací `danger: [{change, why}]`): cokoli
  na uplinku (nativní síť, typ rámců, odebrání sítě, vypnutí portu nebo zařazení do bridge); síť správy (VLAN bridge,
  odebrání sítě správy z bridge, adresa správy); tytéž změny na portu, za kterým je switch nebo AP (soused z MNDP/LLDP,
  `_infra_neighbor`); LACP vytvořené, zrušené nebo s jinými členy; odebrání sítě, ve které jsou právě klienti (čerstvé
  řádky tabulky klientů pro daný port / VLAN). Bond zastupuje své členy. Brána (`gwcfg.reconcile` popisuje změny
  pevnými větami, `danger.gateway` je pozná; test hlídá, že se tak pořád píšou): změna adresy sítě, zrušení sítě nebo
  jejího DHCP serveru, správa routeru už ne z některé adresy, zrušení VPN serveru i s klienty.
- **Nikdy nebezpečné**: přidání tagované sítě, port koncového zařízení (síť, profil, PoE, popis), DHCP rozsahy
  a rezervace, DNS záznamy, Wi-Fi.
- **Nikdy automaticky**: nebezpečné kroky se ukládají s plánem (`config_plan.changes.danger`) a `plans.approve_plan`
  takový plán odmítne, pokud volající nepředá `danger_ok` – jedna brána pro všechny cesty (uložení záměru
  v `autoapply`, automatické sladění, hromadné změny, průvodce adopcí). Projde jen `POST …/plans/{id}/approve`
  s `{"danger_ok": true}`, tedy člověk s právem schvalovat, který zaškrtl potvrzení; auditní záznam schválení uvádí
  potvrzené kroky (`danger_confirmed`).
- **Jeden nebezpečný krok podrží celý plán zařízení** – bezpečné kroky se neoddělují, aby zařízení nezůstalo v půli
  cesty. Ostatní zařízení lokality se nasadí jako obvykle.
- **Rozhraní**: po uložení dialog ukáže kroky (nebezpečné červeně s důvodem), pojistky (commit-confirm, co nevidí,
  MNG port zařízení) a zaškrtávátko, které odemkne „Nasadit“. Stejný dialog se otevírá z Aktivita → Změny, kde je
  takový plán označený.

Nepokrývá: průvodce scénářem linek (WAN) a VPN – jsou to výslovné akce s vlastním náhledem.
Neověřeno na skutečném hardwaru.

## Pojistka hlídá i zařízení za změněným (`guard.py`, migrace 0076)

Commit-confirm potvrdil změnu, jakmile se znovu ozvalo samo změněné zařízení. 16. 12. 2026 to nestačilo: změna na core1
se potvrdila, i když core2 za ním zůstal odříznutý. Teď potvrzení čeká na zařízení, která jsou v ustálené mapě pod
změněným (`infra_state.parent`, stejný strom jako u oken restartu).

- **Hlídaná** jsou zařízení pod ním, která se ozvala do 3 minut před odesláním změny (`FRESH`) a nejsou ve vlastním
  okně restartu. Zařízení, které bylo offline už předtím, o změně nic neříká. Hlídané zařízení zůstává hlídané, i když
  ho controller po 5 minutách označí jako offline; co je pod změněným, se poznamená při předání změny
  (`guard.snapshot`), protože mapa se může přestavět bez odříznutého zařízení.
- Při každém hlášení změněného zařízení (`services.checkin`): všechna hlídaná se ozvala po nasazení změny → `ok`,
  potvrzení odejde jako dřív; některá ještě ne a uplynulo méně než 150 s (`GRACE`) → `wait`; potom → `hold`: potvrzení
  neodejde, takže zařízení změnu po svých 5 minutách samo vrátí. Verdikt není konečný – opožděné zařízení změnu před
  termínem ještě pustí.
- Poslední pohled se ukládá s plánem (`config_plan.guard`); když pojistka začne držet, audit dostane
  `plan.guard_hold` se zařízeními, která mlčí. Důvod je vidět v liště nasazování („čekám, až se ozvou zařízení za
  ním…“, „změna se vrátila – …“), v přehledu změn zařízení a v upozornění `change_rolled_back`.
- `kick_needed` potvrzení, které ještě čeká, neuspěchává.
- Platí pro každý plán s návratem (porty, sladění, DHCP, hardening, VPN, WAN); převzetí má vlastní potvrzení.

Co nevidí: provoz klientů (ti se controlleru nehlásí) a zařízení třetích stran. Falešné podržení je možné, když
zařízení za ním vypadne ve stejných minutách z jiného důvodu – změna se vrátí a jde nasadit znovu. Neověřeno na
skutečném hardwaru.

## Osobní účty v RouterOS (`rosaccounts.py`, migrace 0077, maketa 52)

Když se do WinBoxu všichni hlásí jako `admin`, je historie změn zařízení k ničemu („kdo to udělal?“). Uživatel
controlleru proto může mít na zařízeních pojmenovaný účet – pro WinBox a pro nouzi, když controller nejede (účet je
přímo na zařízení, dostupný z MNG portu).

- **Účet** (`ros_account`, na uživatele controlleru, nejsou to data tenanta): jedno jméno všude, navržené z e-mailu
  (`karel.dvorak@…` → `kdvorak`), jedinečné; `admin`, servisní účet controlleru a jména začínající `mtc` se odmítnou.
  `scope` `all` = všude, kde má uživatel roli (řídí se `role_binding`: přidaný tenant = účty se založí, odebraný =
  zmizí), `selected` = jen zaškrtnutí tenanti. Zakládá ho superadmin (`PUT /api/admin/users/{id}/ros-account`).
- **Práva**: role v tenantovi → vestavěná skupina RouterOS: superadmin a správce tenanta `full`, technik `write`,
  jen čtení `read`.
- **Heslo** (`ros_account_tenant`, data tenanta s RLS): generované (20 znaků bez zaměnitelných), pro každého tenanta
  jiné, zašifrované `SecretBox` (kontext `rosacct:<uživatel>:<tenant>`). **Vidí ho jen majitel** –
  `POST /api/admin/me/ros-accounts/reveal` po opětovném zadání hesla do controlleru; každé zobrazení je v auditu
  (`ros_account.reveal`, špatné heslo `ros_account.reveal_failed`, zapsané před chybou) a je omezený počet pokusů.
  Správce ho nevidí nikdy: superadmin (všichni tenanti) nebo správce tenanta (svůj tenant) může jen nechat
  vygenerovat nové (`…/ros-account/reset`). Majitel si může nastavit vlastní heslo (12–64 tisknutelných ASCII znaků);
  heslo do controlleru se odmítne.
- **Zařízení**: řízená vždy. Sledovaná jsou jediná výjimka z pravidla „sledované zařízení controller nemění“:
  operátor může účty povolit globálně (`system_setting` `ros_accounts`) a po lokalitách (`site.ros_accounts`: NULL =
  podle globálního). Vypnutí účty, které tam controller založil, zase odebere. Kde to povolené není, najde majitel
  ve svém profilu příkaz ke vložení do WinBoxu.
- **Doručení**: `rosaccounts.sync` (worker v každém kole a každá změna účtu, role nebo nastavení) porovná, co má
  které zařízení mít, s tím, co tam controller dal (`ros_account_device.state`: `{jméno: {u, g, r}}`, `r` = revize
  hesla), a zařadí příkaz `accounts`; do auditu jde `ros_account.push` se jmény a skupinami. Heslo se rozšifruje až
  při sestavení skriptu pro zařízení – nikdy není v `device_command.params`, v auditu ani v logu. Skript sahá jen na
  uživatele s komentářem `mtc user`; ručně založeného uživatele stejného jména nechá být. Odebrání zařízení
  z controlleru je odstraní.

Neověřeno na skutečném hardwaru. Změna hesla dorazí na zařízení při jeho dalším hlášení; offline zařízení má staré
heslo, dokud se nevrátí.

## Ruční změny (`manual.py`, migrace 0078, maketa 53)

Někdo změní zařízení ve WinBoxu. Controller to už čte z historie zařízení (`changelog.py`, tabulka `config_change`);
tady se z každé takové změny stává **záznam, který je potřeba uzavřít** a který jde dohledat: kdo, odkud, kdy,
jakými příkazy, jak konfigurace vypadala před změnou a po ní a kdo o ní jak rozhodl.

- **Zálohy.** Když se zaznamená ruční změna (`manual.recorded`), připojí se poslední záloha starší než změna jako
  `backup_before` a první pořízená po ní jako `backup_after`. Když žádná není, záloha se hned vyžádá
  (`device.backup_at = NULL`, worker ji vezme v dalším kole; jen u zařízení se zapnutými zálohami) a připojí se při
  uložení (`manual.backup_stored`, i když je export stejný jako poslední verze). Připojené zálohy jsou připnuté
  (`device_backup.pinned_until`, 400 dní) – retence je nikdy nepromaže.
- **Rozhodnutí** (`decision`, `decided_at`, `decided_by`, `note`, `detail`): zapisuje se jednou, správcem tenanta
  nebo superadminem; technik jen čte. Aplikační role smí měnit jen tyto sloupce a odkazy na zálohy – ne to, kdo co
  udělal (`tests/db/checks.sql`). Z rozhraní záznam smazat nejde; záznamy zanikají po 400 dnech se zbytkem historie
  změn.
  - **Řízené zařízení, které se liší od záměru** (`manual.drift`): controller neumí říct, který záznam způsobil
    který rozdíl, proto se rozhoduje o rozdílu zařízení jako celku a rozhodnutí uzavře všechny jeho otevřené
    záznamy. `reconcile()` nově vrací i porty, na které by sáhl (`ports`); port mezi nimi, který jde popsat výjimkou
    (`switchcfg.ports_as_is(..., every=True)` – každý port kromě uplinku, MNG portu a členů bondu), nebo ručně
    vytvořený bond jde **přijmout**: jeho dnešní stav se uloží do záměru zařízení (`takeover._merge_as_is`), na
    zařízení nic nejde a sladění i čistá přestavba ho od té chvíle zachovají. Všechno ostatní – a to, co se správce
    rozhodl vrátit – se **vrátí** běžným plánem sladění (koncept z `generate_switch_plans(only={device},
    auto=False)`): schvaluje se jako každá změna, nebezpečné kroky čekají na potvrzení (B7) a hlídá ho pojistka
    (B9). `detail` drží, co se přijalo, co se vrací a plán; deník ukazuje stav toho plánu.
  - **Změna mimo řízenou část, nebo sledované zařízení**: záznam jde jen **vzít na vědomí** (s poznámkou). Dokud
    se řízené zařízení liší od záměru, vzetí na vědomí se odmítne.
- **Vlastní práce controlleru** není ruční změna, ale zařízení ji může do historie zapsat pod lidským jménem:
  skript spuštěný check-inem běží jako vlastník plánovače check-inu (ten, kdo zařízení adoptoval). Změnu, jejíž celý
  časový rozsah spadá do vlastního příkazu controlleru (`device_command`: 30 s před odesláním až 60 s po dokončení)
  nebo plánu na tom zařízení, uzavře systém jako `own` („nejspíš změna z controlleru“, s příkazem nebo plánem, se
  kterým se kryje). Zůstává v deníku i v historii změn; k rozhodnutí se nenabízí. Cena: ruční změna udělaná ve
  stejné minutě dostane stejné označení.
- **Čistá přestavba.** Controller nikdy neslučuje do běžící konfigurace, takže čistá konfigurace postavená ze
  záměru (převzetí, přestavba) neobsahuje změny mimo řízenou část ani ty nerozhodnuté – vzetí na vědomí nic
  nechrání. Náhled převzetí je proto vypíše (`manual.lost`, `manual_lost`) s tlačítkem, které zkopíruje jejich
  příkazy, aby šly potom vrátit ručně. Controller je sám nepřehrává: pouštěl by uvnitř přestavby příkazy, kterým
  nerozumí.
- **API**: `GET …/devices/{id}/manual` (otevřené záznamy, poslední rozhodnutí, rozdíl), `POST …/manual/decide`
  `{ports, bonds, note}`, `POST …/manual-changes/{id}/ack` `{note}`, `GET …/manual-changes?days=&who=&device=&state=&q=`.
  Audit: `manual.decide`, `manual.ack`.
- **UI**: panel zařízení → Statistiky a historie: „Ruční změny k rozhodnutí“ nad historií změn, s příkazy, oběma
  zálohami a jejich rozdílem; dialog rozhodnutí (přijmout / vrátit u každého portu, co jde jen vrátit, nebezpečné
  kroky červeně). Aktivita → Ruční změny: deník přes celého zákazníka s filtry (kdo, zařízení, období, čeká /
  rozhodnuto, text) a exportem do CSV.
- **Meze.** Historie zařízení je v jeho paměti: změnu udělanou krátce před restartem najde jen porovnání záloh, bez
  jména. Odkud změna přišla (WinBox, adresa), je známo, jen když zařízení posílá log do controlleru. Přijmout jdou
  porty a bondy; změnu na uplinku, v síti správy nebo na MNG portu jde jen vrátit.

## Plán (dohodnuto, zatím neuděláno)

Pořadí podle domluvy; u každé položky je, co je potřeba rozhodnout nebo ověřit předem.

1. **Délka klíče vlastní CA a certifikátů** – dnes RSA 2048 (kvůli `fetch` a SSTP na RouterOS, který jiné než
   RSA šifry nenabízí); doplnit volbu 3072/4096 bitů. **Nejdřív ověřit na skutečném MikroTiku**, že delší klíč
   zvládne `fetch` i SSTP. Data v databázi se to netýká (AES-256-GCM, `SecretBox`).
2. **Firewall** (makety 26–28), postupně: ~~přehled a kontrola~~ (hotovo, viz výše) → ~~úprava pravidel mezi zónami s výjimkami~~ (hotovo, viz výše) → přesměrování portů s kontrolou rizika → blokování
   a dočasné výjimky. Úpravy jen na bráně řízené controllerem, vždy s náhledem příkazů a samočinným návratem;
   **zkoušet jen na testovacím MikroTiku**. Hromadné převzetí zařízení a import z The Dude se nedělá.
3. **Náhled změny před použitím** (maketa 17) – porovnání, co se změní, ruční úprava příkazu jen pro vybrané
   role, „Vrátit tuto změnu“.
   - **Kontrola příkazů proti slovníku konzole**: ručně upravený příkaz se před odesláním ověří proti seznamu
     cest, příkazů a parametrů pro verzi RouterOS daného zařízení (překlep v cestě nebo parametru, neplatná
     hodnota, neuzavřené uvozovky). Kontroluje syntaxi, ne záměr. Zdroj slovníku: výpis `/console/inspect`
     z vlastního zařízení, nebo hotové výpisy projektu restraml (tikoci) – **nejdřív ověřit jejich licenci**
     a velikost; do balíčku jen to, co licence dovolí, a nic se nestahuje bez pokynu provozovatele.
3a. **Záložní linka a směrování sítí přes jinou linku** (zadání „Dual-WAN Failover, SLA Monitoring a PBR“),
   postupně: ~~čtení a rozbor dnešního nastavení~~ (hotovo, viz výše) → přepínání linek (Netwatch se sondami
   drženými na lince přes pravidla podle cíle, víc cílů, prodleva před návratem, mazání spojení přeložených na
   mrtvou linku, jednotný zápis do logu → alert a incident) → směrování sítí přes jinou linku se zálohou (tabulky
   plněné přes `default-route-tables`, pravidla pro vnitřní cíle napřed) → NAT a příchozí spojení (maškaráda na
   každé lince, značka spojení podle příchozí linky, FastTrack jen pro spojení bez značky). O přepnutí rozhoduje
   router sám, controller jen nastavuje a ukazuje. Jen RouterOS 7.25+, jen REST API. **Zkoušet jen na testovacím
   MikroTiku se dvěma linkami.**
3b. **Nápady z TikManageru** (astukestarr/tikmanager, MIT; makety 29–31, pořadí odsouhlaseno 3. 12. 2026).
   ~~Kontrola device-mode při adopci~~ (hotovo, viz Device-mode). Dál, každý krok až po „postav to“:
   - **Blokování** (maketa 29, záložka Firewall → Blokování a výjimky), platí pro zákazníka s výjimkami lokality,
     jen na řízených branách, přes plán s náhledem a samočinným návratem:
     - *Země*: rozsahy z DB-IP Lite (country, CC BY 4.0, už je v `geoip.py`; nahrává / stahuje jen provozovatel).
       Na bránu jako address-list `mtc-geo` s položkami s `timeout` – ty se neukládají do konfigurace, po
       restartu zmizí a nezvětšují export ani zálohu. Nahrává se skriptem po dávkách s `:delay` a kontrolou
       `cpu-load`; brány pod 128 MB RAM se přeskočí. Zahazuje se v `/ip firewall raw` (před sledováním
       spojení, levné pro CPU), před ním `accept` pro `mtc-never`. Režim „povolit jen vybrané“ při prázdném
       seznamu by zablokoval vše – pravidlo proto po startu vypne plánovač a zapne ho až nahrání seznamu.
     - *Známé škodlivé sítě*: Spamhaus DROP, FireHOL Level 1, stejný mechanismus (`mtc-bad`, oba směry).
       **Před stavbou ověřit licence obou seznamů** (FireHOL je složený z cizích zdrojů) a že se stahují jen
       po zapnutí provozovatelem.
     - *Hádání hesel*: řádky `login failure … from <adresa> via …` z logů zařízení (`devlog.py`, syslog přes
       tunel) se sčítají napříč všemi branami; po N pokusech za M minut adresa do `mtc-block` s `timeout` na
       všech řízených branách. Nastavuje provozovatel (data přes zákazníky), výchozí vypnuto.
     - *Nikdy neblokovat* (`mtc-never`): controller, brány a zařízení, adresy, ze kterých se za 30 dní
       přihlásili uživatelé controlleru, ruční seznam; neveřejné adresy se nikdy nepočítají.
   - **WinBox přes controller** (maketa 30) – *postaveno 12/2026*: `winbox.py` (relace, uživatel a pojistka na
     zařízení, `reap` ve workeru), `wbrelay.py` (služba `mtc-winbox`, asyncio relay), tabulka `winbox_session`
     (migrace 0063, RLS), nastavení Nastavení → Vzdálený přístup (výchozí vypnuto), u zařízení ⋯ → WinBox přes
     controller. Uživatel `mtc-wbx-<jméno>-<hex>`, pojistka = jednorázový plánovač se stejným jménem na čas
     zařízení + nejdelší délka relace. Nečinnost = žádné otevřené spojení přes relay po `idle_min`.
     Původní návrh: technik klikne „Otevřít WinBox“ (s důvodem → audit); controller
     založí na zařízení dočasného uživatele `mtc-<jméno>-<náhoda>` (skupina full pro správce, read pro
     technika, `address=` jen adresa controlleru v tunelu, náhodné heslo v `SecretBox` jen po dobu relace)
     a otevře TCP port z rozsahu (výchozí 40000–40049), který přijme spojení jen z veřejné adresy technika
     a přeposílá ho tunelem na 8291 zařízení (asyncio, bez závislostí; WinBox je šifrovaný end-to-end,
     controller vidí jen šifrovaný proud). Relace 30 min, prodloužení do 4 h, konec po 10 min nečinnosti; po
     konci uživatel pryč, záloha + export → změny v historii konfigurace. Pojistka na zařízení: plánovač smaže
     uživatele sám po max. délce relace, kdyby controller vypadl. WinBox na zařízení zůstává povolený jen pro
     adresu controlleru (už dnes).
   - **Výpadek poskytovatele a povinné cíle** (maketa 31): poskytovatel linky z veřejné adresy (DB-IP Lite ASN,
     ruční přepis). Když u stejného ASN vypadnou aspoň 2 lokality do 5 minut, incidenty se spojí do „pravděpodobně
     výpadek poskytovatele“. Provozovatel vidí lokality všech zákazníků, správce zákazníka jen své (cizí
     zákazníky jen jako počet). Povinné cíle = tabulka zákazníka (RLS): název, adresa, lokality, ping z vnitřní
     adresy brány; na zařízení jako Netwatch `mtc-req:<id>` se `src-address` (měří router každou minutu),
     stav čte inventura (sekce `netwatch` už je) → alert / incident.
4. **Incidenty, druhý krok** – zvýraznění příčiny a následků na mapě, další druhy příčin (smyčka, STP), kdo
   incident řeší.
5. **Export pro podporu** se skrytím citlivých údajů – až bude, nesmí projít hesla a klíče, sériová čísla,
   SNMP community, proměnné kontejnerů ani veřejné adresy v podobě, která jde převést zpět.
