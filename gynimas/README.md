# Centralizuota žurnalų analizės ir anomalijų aptikimo sistema

Paulius Turauskas, Vilniaus universiteto bakalauro darbas.

Ši demonstracija leidžia patikrinti, kaip sistema surenka žurnalus, aptinka anomalijas ir parodo įspėjimą su jį sukėlusiomis eilutėmis. Iš pradžių sistema imituoja keturis įrenginius ir generuoja jų žurnalus. Detektorius analizuoja gaunamą srautą nuo paleidimo, todėl įspėjimų istorija iš pradžių tuščia.

## Paleidimas

Reikia veikiančios „Docker Desktop“ su „Linux“ konteineriais arba „Docker Engine“ su „Compose“ v2 ar naujesne versija. Pirmam paleidimui reikia interneto ryšio. Atskirai diegti „Python“, „Node.js“ ar žurnalų siuntimo agentų nereikia.

Išskleiskite visą ZIP archyvą. Kataloge, kuriame yra **compose.yaml**, atverkite terminalą arba „PowerShell“ ir vykdykite vieną komandą.

```sh
docker compose up -d --build --wait
```

Pirmą kartą atvaizdų atsisiuntimas ir paruošimas gali trukti kelias minutes. Komandai pasibaigus, atverkite valdymo skydelį.

| Sąsaja | Adresas | Vartotojas | Slaptažodis |
| --- | --- | --- | --- |
| Valdymo skydelis | http://127.0.0.1:18080 | admin | Bakalauras-demo |
| Grafana | http://127.0.0.1:13000/d/log-analysis-overview | admin | Bakalauras-demo |

Abu adresai pasiekiami tik šiame kompiuteryje. Prisijungimo duomenys skirti vietinei demonstracijai. Nenaudokite jų diegdami sistemą tinkle.

## Patikra per kelias minutes

**Apžvalga.** Palaukite iki minutės, kol pasirodys pirmieji įrašai. Užrašas „Gyvai“ rodo ryšį su serveriu. Užvedę pelės žymeklį ant sistemos būsenos, matysite atskirų paslaugų būklę. Kol atkeliauja pirmieji įrašai, gali būti rodoma „Yra trikdžių“. Būklė tikrinama kas 30 sekundžių. Sulaukite užrašo „Sistema veikia“.

Viršuje rodomas visų įrenginių įrašų ir klaidų skaičius per paskutines penkias minutes. Vidutinis įrašų skaičius per minutę skaičiuojamas iš tų pačių penkių minučių. Grėsmių rodiklis apima paskutinės valandos vidutinio ir aukštesnio lygio taisyklių įspėjimus iš 100 naujausių įspėjimų.

Grafike „Žurnalų srautas“ pasirinkite „Paskutinė valanda“. Kiekvienas stulpelis rodo dviejų minučių įrašų skaičių. Iš pradžių duomenys matomi tik grafiko dešinėje. Pasirinkę vieną įrenginį, stebėkite, kaip pasikeičia grafikas ir jo suvestinė. Viršutiniai rodikliai ir įspėjimų lentelės lieka bendri. Prieš tęsdami pasirinkite „Visi įrenginiai“.

**Įrenginiai.** Žemėlapyje raskite „MacBook“, „Windows 11 PC“, „Maršrutizatorius“ ir „Web serveris“. Spustelėkite „Web serveris“ ir peržiūrėkite jo veiksmus bei skirtuką „Visi logai“. Sintetiniai įrenginiai nesiunčia procesoriaus ar atminties rodiklių.

Norėdami išbandyti „Linux“, įrenginių sąraše spustelėkite „Pridėti demonstracinį įrenginį“. Įveskite pavadinimą, pvz., „Linux PC“, IP adresą `192.168.1.70`, pasirinkite „Linux“ ir spustelėkite „Pridėti“. Kai pasirodys pirmieji įrašai, žemėlapyje atverkite naują įrenginį. Skirtuke „Visi logai“ matysite imituojamus „Ubuntu 24.04 LTS“ įrašus. Sistema prie įvesto IP adreso nesijungia.

**Anomalijos.** Srauto grafike galioja apžvalgoje pasirinktas įrenginys ir laikotarpis. Raudonas taškas žymi intervalo, kuriame yra bent vienas rodomas įspėjimas, pabaigą. Lentelė „Įspėjimai pagal tipą“ apibendrina iki 20 naujausių įspėjimų. Jei įspėjimų daugiau, sąrašą galima išplėsti iki 100.

Atverkite įspėjimą „Bandymas įsilaužti per SSH“. Palyginkite šaltinio IP adresą, įvykio laiką ir įrašus skiltyje „Žurnalo eilutės“. Laikas skydelyje rodomas pagal naršyklės laiko juostą, o įrašuose žyma `+00:00` reiškia UTC. Demonstracija generuoja žurnalo eilutes ir nesijungia prie kitų kompiuterių.

**ATT&CK aprėptis.** Virš matricos nurodyta, kiek technikų turi aptikimo taisykles ir kiek jų aptikta. Varnelė prie technikos kodo reiškia, kad įspėjimų istorijoje yra su ja susietas įspėjimas. Demonstracijoje tikėtini T1110.001 ir T1046 aptikimai. Darbe aprašyto eksperimento tikslumo iš demonstracijos duomenų apskaičiuoti negalima.

**Grafana.** Atverkite lentelėje pateiktą nuorodą ir pasirinkite paskutinę valandą. Palyginkite srauto pokyčius abiejuose skydeliuose. „Grafana“ grafike „Logų srautas per laiką“ kiekvienas taškas apima vieną minutę, o apžvalgos valandos grafike stulpelis apima dvi minutes.

### Automatinė patikra

Tame pačiame kataloge vykdykite komandą. Ji prisijungia prie API, patikrina demonstracinį režimą, paslaugų būklę, srautą, paros grafiką, įspėjimą ir jo žurnalo eilutes, ATT&CK aptikimus ir „Grafana“ skydelį. Patikra gali laukti iki 90 sekundžių.

```sh
docker compose exec -T dashboard python patikra.py
```

Sėkmingos patikros paskutinė eilutė yra **„Patikra sėkminga.“** Įrašų ir įspėjimų skaičiai gali skirtis.

## Sustabdymas ir pakartojimas

Sustabdykite demonstraciją išsaugodami duomenis.

```sh
docker compose down
```

Vėl paleisti galite komanda `docker compose up -d --wait`. Kiekvieną kartą paleidus valdymo skydelio konteinerį sugeneruojama nauja demonstracinių įvykių seka. Įprastas sintetinis srautas siunčiamas kas 5 sekundes.

**Tik jei norite pašalinti demonstracijos duomenis**, vykdykite `docker compose down -v`. Bus ištrinti šio „Compose“ projekto žurnalai, paskyros, įspėjimai ir nustatymai. Pradinius failus galėsite paleisti iš naujo.

## Jei nepavyksta paleisti

- Patikrinkite, ar veikia „Docker“, komandomis `docker info` ir `docker compose version`. Jei parinktis `--wait` neatpažįstama, atnaujinkite „Compose“ arba paleiskite be jos ir stebėkite `docker compose ps`.
- Jei prievadas užimtas, šalia `compose.yaml` sukurkite failą `.env`. Atskirose eilutėse įrašykite `DEMO_UI_PORT=18081` ir `DEMO_GRAFANA_PORT=13001`. Pakartokite paleidimą ir adresuose naudokite naujus prievadus.
- Jei po minutės duomenų nėra, patikrinkite, ar veikia visi šeši konteineriai, komanda `docker compose ps -a`. Paskutinius pranešimus parodys `docker compose logs --tail 30 syslog-ng alloy loki anomaly-detector dashboard grafana`.
- Jei diegimas nutrūko atsisiunčiant priklausomybes, patikrinkite interneto ryšį ir pakartokite pirmąją komandą.

## Kur rasti programos kodą

- `dashboard/app/` – „FastAPI“ sąsaja, įrenginių ir įspėjimų paslaugos, žurnalų generatorius bei naršyklės failai.
- `config/` – žurnalų kelias iš „syslog-ng“ per „Alloy“ į „Loki“ ir „Grafana“ skydelio nustatymai.
- `anomaly-detector/` – aptikimo ciklas, taisyklės ir ATT&CK katalogas. Demonstracijoje veikia taisyklės ir statistinis aptikimas. Statistiniam žurnalų kiekio šuolių aptikimui reikia bent valandos istorijos. ML modulis pateikiamas šaltinio kode ir pagal numatytuosius nustatymus yra išjungtas.
- `gynimas/patikra.py` – automatinė veikimo patikra.

Šis paketas skirtas vietinei programos peržiūrai. Darbo tyrimo duomenų rinkiniai, laboratorinių bandymų aplinka ir diegimas organizacijos tinkle į jį neįtraukti.
