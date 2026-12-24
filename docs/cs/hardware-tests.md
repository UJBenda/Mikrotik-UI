# Testy na skutečném hardwaru

Automatické testy ověřují skripty, které controller vytvoří, ne to, co s nimi RouterOS udělá. Tady je vidět, co už se
vyzkoušelo na skutečném zařízení, na jakém modelu a s jakou verzí RouterOS, a jak vyzkoušet zbytek.
Instalaci a adopci popisuje [test-plan.md](test-plan.md).

**Dokud neprojde S1–S9, nepřidávají se nové moduly.**

## Výsledky

`OK` = prošlo · `CHYBA` = neprošlo · `–` = nezkoušeno. Výsledek platí jen pro uvedený model a verzi; pro jinou
kombinaci přidej řádek.

| Test | Co | Výsledek | Model | RouterOS | Datum |
| --- | --- | --- | --- | --- | --- |
| S1 | Čisté převzetí switche | – | – | – | – |
| S2 | MNG port a MAC WinBox | – | – | – | – |
| S3 | Automatický návrat po odříznutí | – | – | – | – |
| S4 | Návrat nepřepíše ruční opravu | – | – | – | – |
| S5 | Pojistka pro zařízení za změněným | – | – | – | – |
| S6 | Ruční změny | – | – | – | – |
| S7 | Osobní účty v RouterOS | – | – | – | – |
| S8 | Obnova ze zálohy po resetu | – | – | – | – |
| S9 | Kontrola příkazů proti konzoli | – | – | – | – |
| G1 | Převzetí brány a pravidla zón | – | – | – | – |
| G2 | Více internetových linek | – | – | – | – |
| G3 | WireGuard pro klienty | – | – | – | – |
| G4 | WireGuard mezi lokalitami | – | – | – | – |
| G5 | IPsec k cizímu zařízení | – | – | – | – |
| G6 | IPv6 od poskytovatele | – | – | – | – |
| G7 | Statické DNS záznamy | – | – | – | – |

Na skutečné síti už bylo nahlášeno jako funkční (listopad 2026, modely a verze nezapsané): matice zón firewallu jen pro
čtení, grafy 60GHz spoje, odezva a dostupnost internetu, upozornění na nespravované switche, chyby ethernetových portů.

## Co je potřeba

- Dva testovací switche s RouterOS v7, o jejichž konfiguraci můžeš přijít: **A** zapojený do routeru, **B** zapojený za
  A. S1–S9 nic dalšího nepotřebují. Na druhé kolo se hodí model s 16 MB flash.
- Samostatná testovací lokalita v controlleru se sítěmi: správa 99, kanceláře 10, hosté 20.
- Notebook s WinBoxem a fyzický přístup k oběma switchům.
- Pro G1–G7 testovací router. **S1–S6, S8 a G1–G7 nikdy nezkoušej na zařízení, přes které jde ostrý provoz.**

Před každým testem si stáhni export zařízení do notebooku (`/export file=before`). Když něco selže, zastav se,
zařízení zatím neopravuj a ulož si výstup:

```
/system resource print
/log print where message~"mtc|obnova"
/export
```

Než export někomu pošleš, smaž z něj hesla, klíče a token check-inu.

## Kolo 1 – switche

Jdi v tomhle pořadí, pozdější testy stojí na dřívějších.

### S1 – Čisté převzetí switche

1. Adoptuj A i B jako sledovaná zařízení testovací lokality a počkej na první inventuru.
2. A → Nastavení → Převzít do řízení. V náhledu zkontroluj port uplinku a že tam není žádná překážka. Vytvoř plán
   převzetí a schval ho v Aktivita → Změny.
3. **Prošlo:** switch se resetuje a do 15 minut se znovu ozve, plán je provedený a v logu je `mtc: bootstrap hotov`.
   Notebook v kancelářském portu dostane kancelářskou adresu.
4. Totéž s B. Po hodině otevři jeho nastavení znovu: controller nenabízí žádný rozdíl proti záměru.

### S2 – MNG port a MAC WinBox

1. A → Nastavení → Nouzový přístup: vyber volný port a nasaď. Vytiskni list nastavení.
2. Zapoj notebook do toho portu. **Prošlo 1:** WinBox → Neighbors ukáže A a přihlášení přes MAC funguje.
3. Zapoj notebook do kancelářského portu. **Prošlo 2:** přihlášení přes MAC nefunguje.
4. Zkus MNG port změnit v editoru portu a hromadnou změnou. **Prošlo 3:** obojí ho nechá být.

### S3 – Automatický návrat po odříznutí

Funguje, když je controller mimo síť správy switche (A na něj jde přes bránu). Když jsou ve stejné síti, krok 1
vynech, nasaď změnu nevyužitého portu a v okamžiku, kdy nasazování začne, vytáhni uplink; zapoj ho až po 6 minutách.

1. V sítích lokality nastav síti správy **špatnou bránu** (nepoužitou adresu z té sítě), pak dej A jeho dnešní adresu
   jako statickou a ulož. B nech na DHCP.
2. **Prošlo 1:** samo se nic nenasadí; dialog ukáže krok červeně a „Nasadit“ je zamčené, dokud nezaškrtneš potvrzení.
3. Potvrď a nasaď. A se přestane hlásit.
4. **Prošlo 2:** asi do 5 minut se A samo vrátí na původní adresu, znovu se ozve a plán je označený jako vrácený.
   V `/system scheduler print` a `/system script print` už není `mtc-revert`.
5. Před dalším testem vrať v sítích lokality správnou bránu.

### S4 – Návrat nepřepíše ruční opravu

1. Připrav špatnou bránu jako v S3, ale zatím ji nenasazuj. Pak změň na A síť nevyužitého portu (kanceláře → hosté)
   a ulož; čekající změna teď obsahuje obojí. Potvrď a nasaď.
2. Než se A vrátí, připoj se z **MNG portu** WinBoxem přes MAC a nastav PVID toho portu ručně na 99.
3. **Prošlo:** po návratu je adresa správy původní a port má **tvoji** hodnotu. V logu je
   `zmenen rucne po zmene - ponechavam`. Pak vrať správnou bránu i port.

### S5 – Pojistka hlídá i zařízení za změněným

1. Na A nastav výjimku portu, který vede k B: access, kanceláře. B přijde o síť správy, A ne.
2. Změna je červená (za portem je switch). Potvrď ji a nasaď.
3. **Prošlo:** A se dál hlásí, ale lišta nasazování píše, že čeká na zařízení za ním. Změna se nepotvrdí, A ji asi po
   5 minutách vrátí a B se znovu ozve. Historie změn jmenuje B. Výjimku pak zruš.
4. Kontrola opačným směrem: změň na A nevyužitý port. **Prošlo:** potvrdí se zhruba do dvou minut.

### S6 – Ruční změny

Tenhle test ověřuje i předpoklad, pod jakým jménem RouterOS zapisuje to, co udělá skript check-inu.

1. Ve WinBoxu změň na A síť portu (kanceláře → hosté) a zvlášť dej `/snmp set enabled=yes`.
2. Počkej na inventuru (při výchozím intervalu 5 minut). **Prošlo 1:** panel zařízení → Statistiky a historie ukáže
   záznam se správným uživatelem, časem a příkazy, později i s oběma zálohami.
3. Rozhodni: port přijmi do záměru. **Prošlo 2:** na A se nic nezmění a rozdíl už se nenabízí.
4. Změň jiný port a zvol vrátit. **Prošlo 3:** připraví se změna; po schválení je port zpátky.
5. Nasaď cokoli z controlleru. **Prošlo 4:** mezi změnami k rozhodnutí se to **neobjeví**.
   Výstup `/system history print detail` pošli bez ohledu na výsledek.

### S7 – Osobní účty v RouterOS

1. Uživatelé: založ si účet na zařízeních. V „Moje účty na zařízeních“ si zobraz heslo.
2. **Prošlo 1:** `/user print where comment="mtc user"` na A ukáže účet se skupinou podle tvé role a jde se s ním
   přihlásit z WinBoxu.
3. Něco s tím účtem změň. **Prošlo 2:** záznam z S6 nese jeho jméno, ne `admin`.
4. Nech vygenerovat nové heslo. **Prošlo 3:** po dalším hlášení zařízení staré přestane platit.
5. Účet zruš. **Prošlo 4:** z A zmizí; původní `admin` zůstane.

### S8 – Obnova ze zálohy po resetu

1. U B vytvoř skript pro obnovu z poslední zálohy, s novým heslem admin, a postupuj podle dialogu (nahrát, reset
   s `run-after-reset`).
2. **Prošlo 1:** log končí `obnova: hotovo, chyb: 0`. Při jiném čísle pošli všechny řádky `obnova: nejde …`.
3. Přihlas se jako `admin` s novým heslem a v controlleru dej ⋯ → Znovu zřídit správu.
4. **Prošlo 2:** B je zase online ve stejné lokalitě a dál řízené; rozdíl posledních dvou záloh ukazuje jen certifikáty
   a servisní účet. Cokoli navíc pošli.

### S9 – Kontrola příkazů proti konzoli

1. Otevři náhled libovolné čekající změny a dej „Zkontrolovat příkazy“.
2. **Prošlo:** výsledek je zkontrolováno, ne „nezkontrolováno“. „Nezkontrolováno“ znamená, že zařízení nevrátilo svůj
   slovník – pošli verzi RouterOS.

## Kolo 2 – brána

Až po kole 1 a jen na testovacím routeru. Každý test začíná průvodcem daného modulu.

- **G1 – převzetí a zóny:** klienti v každé síti dostanou adresu a mají internet; hosté se nedostanou do kanceláří; ze
  strany internetu neodpovídá žádný port. Změna pravidla mezi zónami platí hned.
- **G2 – více linek:** vytáhni hlavní linku. Provoz přejde na záložní a po zapojení se vrátí; zapiš si oba časy.
- **G3 – WireGuard pro klienty:** telefon na mobilních datech se připojí jednorázovou pozvánkou a dostane se jen tam,
  kam jeho zóna smí. Po odebrání klienta spojení skončí.
- **G4 – mezi lokalitami:** obě sítě na sebe vidí; po restartu kteréhokoli routeru tunel sám naběhne.
- **G5 – IPsec:** tunel k cizímu zařízení naběhne, provoz jde oběma směry a přežije obnovu klíčů (nech ho přes noc).
- **G6 – IPv6:** klient dostane adresu z přiděleného prefixu a `ping -6` funguje; z internetu na klienta nejde dosáhnout.
- **G7 – DNS záznamy:** záznam vytvořený v controlleru síť přeloží a ručně vytvořené záznamy zůstanou.
