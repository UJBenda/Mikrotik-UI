<p align="center">
  <img src="../../.github/assets/banner.svg" alt="MikroTik Controller – vlastní správa MikroTiků ve stylu UniFi" width="100%">
</p>

> Česká verze úvodní stránky. Hlavní (anglická) verze: [README.md](../../README.md).

**MikroTik Controller** dává switchům, AP a routerům MikroTik to, na co jsou zvyklí uživatelé UniFi:
jednu webovou konzoli s živou mapou lokality, přehled všech klientů a portů, Wi-Fi spravovanou jako
jedna síť, bezpečné aktualizace firmwaru a časovou osu, která řekne, *co se změnilo a kdy*.
Běží na vašem vlastním serveru s Debianem, je to svobodný software a nikdy nechce otevírat port
na routeru zákazníka.

<p align="center">
  <img src="screenshots/map.png" alt="Mapa lokality se skutečným zapojením, uplinky, STP rootem a bezdrátovým spojem" width="92%">
</p>

## ✨ Čím je jiný

- **Jen odchozí spojení, funguje za NATem i CGNATem.** Zařízení se hlásí přes HTTPS (volitelně SSTP
  tunel na portu 443). Žádná veřejná IP, žádné přesměrování portů, žádná ruční VPN.
- **Změny, které vás nezamknou.** Každá změna jde s potvrzením (commit-confirm): když se zařízení do
  5 minut neozve, samo se vrátí. Změny, které by odřízly správu, se vůbec neodešlou.
- **Dva jasné režimy.** **Sledované** zařízení se jen čte: mapa, klienti, alerty, zálohy, záznam
  změn a aktualizace firmwaru, konfigurace zůstává vaše ve WinBoxu – pro sítě, které už běží.
  **Řízené** zařízení staví controller z čisté konfigurace jako UniFi a drží ho podle záměru
  lokality. Do běžící konfigurace se controller nikdy nevměšuje.
- **Pro ty, kdo se starají o víc sítí.** Multi-tenant od začátku: zákazníci oddělení přes
  row-level security v PostgreSQL, role, povinné dvoufázové ověření (TOTP) a neměnný auditní log.
- **Všechno nastavitelné v rozhraní.** Žádné hledání v konfiguračních souborech – prahy, retence,
  notifikace i zálohy jsou ve webové administraci.
- **Záměrně malý a nudný.** Python + čistý JavaScript, všechny závislosti z balíčků Debianu,
  systemd služby, žádný Docker, žádný build.

## 🚀 Funkce

| | |
|---|---|
| 🗺️ **Topologie a mapa** | Skutečné zapojení z bridge tabulek a LLDP/MNDP, porty na obou koncích, STP root a blokované porty, odhalené nespravované switche, posuvník času. |
| 🔌 **Switche** | Na řízených switchích: sítě lokality (VLAN), profily portů, editor portu, LACP i na nesousedních portech, loop protect, řízení PoE a PoE watchdog, rozbor chyb portů s pravděpodobnou příčinou, historie portů. |
| 📶 **Wi-Fi** | Jeden CAPsMAN na lokalitu, SSID se skupinami AP a VLAN podle hesla, rychlý roaming (802.11r/k/v), optimalizace kanálů a výkonu podle změřeného okolí, hledání cizích AP. |
| 👥 **Klienti** | Kde je který klient připojen, hledání napříč lokalitami, historie připojení, časová osa Wi-Fi s roamingem a důvody odpojení, DHCP rezervace a options, výrobce podle MAC. |
| 📈 **Provoz (NetFlow)** | Provoz po klientech z brány, kdo s kým a přes jakou službu mluví, plus nálezy: skenování sítě, hádání hesel, neobvyklé odesílání, skupiny, které nemají do internetu. |
| 🛡️ **Bezpečnost** | Přehled firewallu s maticí zón, kterou lze na řízené bráně upravovat, test „prošlo by to spojení?“, kontrola vystavení do internetu, nálezy zabezpečení s opravou jedním klikem (u sledovaného zařízení příkazy ke vložení), DHCP snooping nasazený podle topologie. |
| 🌐 **Brána a VPN** | Internetové linky s odezvou a dostupností, scénáře více linek (záložní linka, rozložení zátěže), WireGuard pro lidi (jednorázový odkaz, QR kód, odchod zaměstnance) i mezi lokalitami, IPsec tunely k cizím zařízením. |
| 📡 **Bezdrátové spoje** | PtP spoje mezi MikroTiky: signál, rychlost, ztráty a šum na jedné ose, naučený běžný stav a odchylky. I cizí spoje – Ubiquiti airOS 8 a zařízení s SNMP v1/v2c přes šablony. |
| 🚨 **Incidenty a alerty** | Výpadky sloučené do jednoho incidentu s příčinou podle topologie, servisní okna, ztlumení, notifikace do **Telegramu, Slacku, Nextcloud Talku, e-mailu a webhooků**. |
| 🔄 **Aktualizace** | RouterOS a RouterBOOT po jednom zařízení od okraje sítě dovnitř, hlídání prvního zařízení, plánování a automatické aktualizace v servisním okně. |
| 💾 **Zálohy** | Šifrované zálohy zařízení ukládané jen při změně, porovnání verzí, skript pro obnovu, který proběhne i na zařízení po továrním resetu, a záznam změn (kdo co změnil, i mimo controller). Zálohy controlleru do Nextcloudu, Google Drive, OneDrive nebo Dropboxu. |
| 🧰 **Nasazení** | Adopce jedním příkazem v terminálu, volitelná automatická adopce továrních zařízení a příprava zařízení předem: na stole naklikat porty a VLAN, na místě jen zapojit. |
| 🌍 **Jazyky** | Angličtina, čeština, němčina, španělština a polština – včetně průvodce instalací. Nový jazyk je jeden soubor JSON. |

## 📸 Jak to vypadá

| | |
|---|---|
| ![Přehled](../screenshots/overview.png) **Přehled** – zdraví lokality na první pohled, co je k řešení, internet, klienti a kvalita Wi-Fi | ![Porty](../screenshots/ports.png) **Porty** – rychlost, PoE, co je připojeno, chybovost s pravděpodobnou příčinou, provoz, VLAN |
| ![Zařízení](../screenshots/device-detail.png) **Zařízení** – seznam s filtry, detail jako boční panel | ![Klienti](../screenshots/clients.png) **Klienti** – kde je který klient a jak se mu daří |
| ![Bezdrátové spoje](../screenshots/wireless-link.png) **Bezdrátové spoje** – spoje MikroTik i cizí, vysílače s více klienty | ![Firewall](../screenshots/firewall.png) **Firewall** – kdo smí kam mezi zónami a co brána skutečně dělá |

![Logy a diagnostika](../screenshots/logs.png)
**Logy a diagnostika** – logy zařízení celé lokality na jedné časové ose s filtry.

<sub>Snímky jsou z vestavěných testovacích dat (vymyšlená zařízení a adresy).</sub>

## ⚡ Rychlý start

Potřebujete čistý server s **Debianem 13** (VM nebo železo; amd64, arm64 i armhf) a MikroTiky
s **RouterOS v7**.

```sh
sudo apt update && sudo apt install wget
wget -P /tmp https://github.com/UJBenda/Mikrotik-UI/releases/latest/download/mtcontroller_latest_all.deb
sudo apt install /tmp/mtcontroller_latest_all.deb
```

Aktualizace jsou tytéž dva příkazy. Všechny verze jsou na
[stránce vydání](https://github.com/UJBenda/Mikrotik-UI/releases) (co se změnilo: [CHANGELOG.md](../../CHANGELOG.md));
nejnovější sestavení z `main` je předběžné vydání
[`edge`](https://github.com/UJBenda/Mikrotik-UI/releases/tag/edge).

Instalátor vypíše adresu **průvodce nastavením** a jednorázový kód. Průvodce se zeptá na režim
(lokální síť nebo vzdálená správa), účet administrátora a první lokalitu, vytvoří certifikáty
a heslo záloh a ukáže list pro obnovu, který si bezpečně uschovejte. Pak přidejte první zařízení:
*Zařízení → Přidat zařízení*, vložte příkaz do terminálu MikroTiku a vyberte roli.
Stav serveru kdykoli ověří `sudo mtc-admin doctor`.

Podrobně: [install.md](install.md) · testovací nasazení krok za krokem: [test-plan.md](test-plan.md) ·
co se vyzkoušelo na skutečném hardwaru: [hardware-tests.md](hardware-tests.md).

## 🧭 Jak to funguje

- Každá lokalita má **záměr** (sítě, Wi-Fi, výjimky portů). Řízená zařízení se z něj staví a drží
  se podle něj; sledovaná se jen čtou – viz
  [Sledované a řízené](architecture.md#sledované-a-řízené-prosinec-2026).
- Každá změna je **plán**, který lze prohlédnout, schválit (volitelně druhou osobou) a který zařízení
  samo vrátí, když ztratí spojení.
- Tajemství jsou v databázi šifrovaná a nikdy se nezapisují do logů.

Návrh architektury: [architecture.md](architecture.md) · mapování funkcí UniFi: [unifi-parity.md](unifi-parity.md).

## 🗺️ Plán

Jádro – adopce, topologie, switche, Wi-Fi, klienti, aktualizace, zálohy, alerty – funguje a je
vyzkoušené na skutečných sítích. Dál:

- [x] Přehled firewallu, matice zón a test spojení; pravidla zón na řízené bráně lze upravovat
- [x] Internetové linky, rozbor směrování brány a scénáře více linek (záložní linka, rozložení zátěže)
- [x] WireGuard pro lidi i mezi lokalitami, IPsec tunely
- [x] Provoz z NetFlow s nálezy; cizí zařízení přes SNMP a Ubiquiti airOS
- [x] Incidenty s příčinou podle topologie
- [x] Kontrola generovaných příkazů proti slovníku konzole RouterOS
- [x] Sledované a řízené jako dva oddělené režimy
- [ ] **Firewall** – přesměrování portů, blokace a výjimky
- [x] Okno aktualizace (žádné falešné alerty topologie při upgradu) a mapa ukotvená na uplincích
- [x] Chráněný nouzový port správy a přehledný tisk nastavení každého zařízení
- [ ] Přehled ručních změn na řízených zařízeních: přijmout do záměru, nebo vrátit
- [ ] Režim externího firewallu s napojením na OPNsense (jen čtení)
- [ ] Switche se SwOS přes SNMP

## 🤝 Zapojte se

- **Vyzkoušejte** v labu nebo na méně důležité lokalitě a [napište, co nefunguje](https://github.com/UJBenda/Mikrotik-UI/issues/new/choose).
- **Přeložte** rozhraní do svého jazyka – je to jeden soubor JSON, viz [TRANSLATING.md](../TRANSLATING.md).
- **Programujte** – vývojové prostředí a pravidla v [CONTRIBUTING.md](../../CONTRIBUTING.md).

Bezpečnostní chybu prosím hlaste podle [SECURITY.md](../../SECURITY.md), ne veřejným issue.
Pokud vám projekt pomáhá, ⭐ na GitHubu pomůže dalším ho najít.

## ⚖️ Licence

GNU Affero General Public License verze 3 – viz [LICENSE](../../LICENSE). Bez záruky. Kdo provozuje
upravenou verzi jako síťovou službu, musí jejím uživatelům nabídnout zdrojový kód.

<sub>MikroTik Controller je nezávislý projekt, není spojen se společnostmi MikroTik ani Ubiquiti.
MikroTik, RouterOS, UniFi a další názvy jsou ochranné známky svých vlastníků.</sub>
