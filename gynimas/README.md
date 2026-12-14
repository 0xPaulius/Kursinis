# Centralizuota žurnalų analizės ir anomalijų aptikimo sistema

Paulius Turauskas, Vilniaus universiteto bakalauro darbas.

Ši demonstracija leidžia patikrinti, kaip sistema surenka žurnalus, aptinka anomalijas ir parodo įspėjimą su jį sukėlusiomis eilutėmis. Visi keturi įrenginiai ir jų žurnalai yra sintetiniai. Detektorius analizuoja gaunamą srautą nuo paleidimo, todėl įspėjimų istorija iš pradžių tuščia.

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

1. **Apžvalga.** Palaukite iki minutės, kol pasirodys pirmieji įrašai. Stebėkite, kaip keičiasi paskutinių penkių minučių žurnalų skaičius. Viršutinėje juostoje „Gyvai“ rodo ryšį su serveriu, o „Sistema veikia“ rodo paslaugų būseną. Užvedę pelę ant būsenos, matysite kiekvienos paslaugos būklę. Ji atnaujinama kas 30 sekundžių.
2. **Įrenginiai.** Žemėlapyje raskite „MacBook“, „Windows 11 PC“, „Maršrutizatorius“ ir „Web serveris“. Spustelėkite „Web serveris“ ir peržiūrėkite jo veiksmus bei skirtuką „Visi logai“. Sintetiniai įrenginiai nesiunčia procesoriaus ar atminties rodiklių. Mygtukas „Prijungti kompiuterį“ rodo instrukcijas diegimui organizacijos tinkle. Šiame pakete jų įvykdyti negalima, nes jame nėra tam reikalingų sertifikatų ir šliuzo.
3. **Anomalijos.** Grafike raudoni taškai žymi įspėjimus. Lentelė „Įspėjimai pagal tipą“ rodo, kiek kartų kiekvienas tipas pasikartojo tarp naujausių įspėjimų. Atverkite įspėjimą „Bandymas įsilaužti per SSH“. Palyginkite šaltinio IP adresą, įvykio laiką ir įrašus skiltyje „Raw logs“. Sintetinės eilutės imituoja įvykius, jokių prisijungimų prie kitų kompiuterių nevykdoma.
4. **ATT&CK aprėptis.** Virš matricos nurodyta, kiek technikų padengta taisyklėmis ir kiek jų aptikta. Palyginkite langelius „Yra taisyklė“ ir „Aptikta“. Demonstracijoje tikėtini T1110.001 ir T1046 aptikimai. Tai duomenys iš šios aplinkos įspėjimų istorijos. Darbe aprašyto eksperimento tikslumo iš jų apskaičiuoti negalima.
5. **Grafana.** Atverkite lentelėje pateiktą nuorodą. Skydelyje „Žurnalų analizė - Apžvalga“ pasirinkite paskutines 15 minučių ir palyginkite srautą su pagrindiniu skydeliu.

### Automatinė patikra

Tame pačiame kataloge vykdykite komandą. Ji prisijungia prie API, patikrina paslaugų būklę, srautą, įspėjimo įrodymus, ATT&CK aptikimus ir „Grafana“ skydelį. Patikra gali laukti iki 90 sekundžių.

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
