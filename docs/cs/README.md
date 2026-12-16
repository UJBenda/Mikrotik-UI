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
- **Nejdřív číst, převzít později.** Zařízení lze přidat jen ke sledování a vidět vše, aniž by se
  sáhlo na jeho konfiguraci. Do správy ho převezmete, až budete chtít.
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
| 🔌 **Switche** | Sítě lokality (VLAN), profily portů, editor portu, LACP i na nesousedních portech, loop protect, řízení PoE a PoE watchdog, rozbor chyb portů s pravděpodobnou příčinou, historie portů. |
| 📶 **Wi-Fi** | Jeden CAPsMAN na lokalitu, SSID se skupinami AP a VLAN podle hesla, rychlý roaming (802.11r/k/v), optimalizace kanálů a výkonu podle změřeného okolí, hledání cizích AP. |
| 👥 **Klienti** | Kde je který klient připojen, hledání napříč lokalitami, historie připojení, časová osa Wi-Fi s roamingem a důvody odpojení, DHCP rezervace a options, výrobce podle MAC. |
| 📈 **Provoz (NetFlow)** | Provoz po klientech z brány, kdo s kým a přes jakou službu mluví, plus nálezy: skenování sítě, hádání hesel, neobvyklé odesílání, skupiny, které nemají do internetu. |
| 🛡️ **Bezpečnost** | Přehled firewallu s maticí zón, test „prošlo by to spojení?“, kontrola vystavení do internetu, nálezy zabezpečení s opravou jedním klikem, DHCP snooping nasazený podle topologie. |
| 📡 **Bezdrátové spoje** | PtP spoje mezi MikroTiky: signál, rychlost, ztráty a šum na jedné ose, naučený běžný stav a odchylky. I cizí spoje – Ubiquiti airOS 8 a zařízení s SNMP v1/v2c přes šablony. |
| 🚨 **Incidenty a alerty** | Výpadky sloučené do jednoho incidentu s příčinou podle topologie, servisní okna, ztlumení, notifikace do **Telegramu, Slacku, Nextcloud Talku, e-mailu a webhooků**. |
| 🔄 **Aktualizace** | RouterOS a RouterBOOT po jednom zařízení od okraje sítě dovnitř, hlídání prvního zařízení, plánování a automatické aktualizace v servisním okně. |
| 💾 **Zálohy** | Šifrované zálohy zařízení s porovnáním verzí a záznam změn (kdo co změnil, i mimo controller). Zálohy controlleru do Nextcloudu, Google Drive, OneDrive nebo Dropboxu. |
| 🧰 **Nasazení** | Adopce jedním příkazem v terminálu, volitelná automatická adopce továrních zařízení a příprava zařízení předem: na stole naklikat porty a VLAN, na místě jen zapojit. |
| 🌍 **Jazyky** | Angličtina, čeština, němčina, španělština a polština – včetně průvodce instalací. Nový jazyk je jeden soubor JSON. |

## 📸 Jak to vypadá

| | |
|---|---|
| ![Porty](../screenshots/ports.png) **Porty** – rychlost, PoE, co je připojeno, chybovost s pravděpodobnou příčinou, provoz, VLAN | ![Bezdrátový spoj](../screenshots/wireless-link.png) **Bezdrátové spoje** – provoz, signál, rychlost, ztrátovost a šum na jedné časové ose |
| ![Zařízení](../screenshots/device-detail.png) **Zařízení** – seznam s filtry, detail jako boční panel | ![Klienti](../screenshots/clients.png) **Klienti** – kde je který klient a jak se mu daří |

![Časová osa](../screenshots/timeline.png)
**Časová osa** – alerty, události portů a klientů a změny konfigurace na jednom místě.

<sub>Snímky jsou z vestavěných testovacích dat (vymyšlená zařízení a adresy).</sub>

## ⚡ Rychlý start

Potřebujete čistý server s **Debianem 13** (VM nebo železo; amd64, arm64 i armhf) a MikroTiky
s **RouterOS v7**.

```sh
sudo apt update && sudo apt install git
git clone https://github.com/UJBenda/Mikrotik-UI.git
sudo cp Mikrotik-UI/packages/mtcontroller_*_all.deb /tmp/
sudo apt install /tmp/mtcontroller_*_all.deb
```

Instalátor vypíše adresu **průvodce nastavením** a jednorázový kód. Průvodce se zeptá na režim
(lokální síť nebo vzdálená správa), účet administrátora a první lokalitu, vytvoří certifikáty
a heslo záloh a ukáže list pro obnovu, který si bezpečně uschovejte. Pak přidejte první zařízení:
*Zařízení → Přidat zařízení*, vložte příkaz do terminálu MikroTiku a vyberte roli.
Stav serveru kdykoli ověří `sudo mtc-admin doctor`.

Podrobně: [install.md](install.md) · testovací nasazení krok za krokem: [test-plan.md](test-plan.md).

## 🧭 Jak to funguje

- Každá lokalita má **záměr** (sítě, Wi-Fi, výjimky portů). Spravovaná zařízení se mu přizpůsobí,
  sledovaná se jen čtou.
- Každá změna je **plán**, který lze prohlédnout, schválit (volitelně druhou osobou) a který zařízení
  samo vrátí, když ztratí spojení.
- Tajemství jsou v databázi šifrovaná a nikdy se nezapisují do logů.

Návrh architektury: [architecture.md](architecture.md) · mapování funkcí UniFi: [unifi-parity.md](unifi-parity.md).

## 🗺️ Plán

Jádro – adopce, topologie, switche, Wi-Fi, klienti, aktualizace, zálohy, alerty – funguje a je
vyzkoušené na skutečných sítích. Dál:

- [x] Přehled firewallu, matice zón a test spojení (jen čtení)
- [x] Rozbor internetových linek a směrování brány (jen čtení)
- [x] Incidenty s příčinou podle topologie
- [ ] **Úpravy firewallu** – pravidla zón, přesměrování portů, blokace a výjimky
- [ ] **Dual-WAN** – záloha linky s hlídáním kvality (Netwatch) a směrování podle sítí
- [ ] Kontrola každého generovaného příkazu proti slovníku konzole RouterOS
- [ ] Režim externího firewallu s napojením na OPNsense (jen čtení)
- [ ] Switche se SwOS přes SNMP
- [ ] Jednodušší navigace a nastavení na jednom místě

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
