# CareLog – Palvelukerroksen autorisointi (Vaihe 4)

- **Haara:** `security/service-layer-authorization` (luotu commitista `45c42d2`)
- **Päivämäärä:** 2026-11-28
- **Tila:** Toteutettu ja yksikkötestattu. **PostgreSQL-integraatiotestejä ei ole vielä ajettu** (ks. kohta 10).

Merkinnät:

- **[V]** vahvistettu vaatimus: `carelog/services/CLAUDE.md`, API-suunnitelma v1.1 tai nykyinen koodi
- **[O]** tehty oletus
- **[H]** hyväksymätön suunnittelupäätös: autorisointimatriisin luonnos, odottaa Samulin hyväksyntää

## 1. Lähtötilanne

- Kirjoittavat ja yksityisiä tietueita lukevat palvelufunktiot ottivat jo `actor_user_id`:n ja tarkistivat käyttäjän `get_active_user()`-funktiolla. Yksityiset tietueet rajattiin SQL:ssä `owner_user_id`:llä.
- `add_client()` oli rajattu Adminille (API v1.1).
- Yhteisten tietojen lukufunktiot eivät tarkistaneet käyttäjää lainkaan. Funktiot olivat `get_client`, `get_clients`, `get_service`, `get_services`, `get_trip` ja `get_trips`. README:ssä tämä oli tunnettu rajoitus.
- Käyttäjä oli aloittanut `get_client`/`get_clients`-muutoksen: actor-parametri ja tarkistus olivat koodissa, mutta testit ja kutsukohdat oli päivittämättä.
- Testitulos ennen vaihetta (käyttäjän ilmoittama): 569 passed.

## 2. Havaitut autorisointipuutteet

| # | Luokka | Kohde | Puute |
|---|---|---|---|
| 1 | P2 | `get_client`, `get_clients`, `get_service`, `get_services`, `get_trip`, `get_trips` | Ei käyttäjätarkistusta. Tuntematon tai deaktivoitu käyttäjä olisi voinut lukea asiakas-, palvelu- ja hintatietoja (Broken Function Level Authorization, deny by default puuttui). |
| 2 | P3 | `user_validation.resolve_owner_id()` | Vertailu `user_id == actor["id"]` tehtiin ennen tyyppivalidointia. Koska Pythonissa `True == 1` ja `2.0 == 2`, virheellinen tunniste hyväksyttiin toimijan omaksi. **Hyödyntämispolkua ei ole:** kaikki kutsujat validoivat `user_id`:n etukäteen, ja tallennettu omistaja oli joka tapauksessa `actor["id"]` (int). Kyse on syvyyssuojauksen aukosta, ei oikeuksien korotuksesta. |
| 3 | P2, osittain korjattu | `update_client`, `archive_client`, `update_service`, `add_trip`, `update_trip`, `delete_trip` | Vaativat vain aktiivisen käyttäjän. Matriisiluonnos ehdottaa Admin-rajausta, mutta sitä ei ole hyväksytty **[H]**. Ks. kohta 14. `add_service` on sittemmin rajattu vain adminille (commit `5b189a0`). |

## 3. Käyttöoikeusmalli

| Resurssi | Lukeminen | Kirjoittaminen | Peruste |
|---|---|---|---|
| Asiakkaat | Aktiivinen admin ja worker | Lisäys: admin. Muokkaus/arkistointi: aktiivinen käyttäjä | [V] lukeminen ja lisäys. Muokkaus [H] |
| Palvelut ja hinnat | Aktiivinen admin ja worker | Lisäys: vain admin (commit `5b189a0`). Muokkaus: aktiivinen käyttäjä | [V] lukeminen. Lisäys toteutettu. Muokkaus [H] |
| Tallennetut matkat (`trips`) | Aktiivinen admin ja worker | Aktiivinen käyttäjä | [V] yhteistä dataa. Kirjoitusoikeudet [H] |
| Käynnit | Worker omat, admin kaikki | Worker omat, admin myös toiselle | [V] |
| Työntekijän vaihto | – | Vain admin, vain suunniteltu käynti | [V] |
| Kulut | Worker omat, admin kaikki | Worker omat, admin myös toiselle | [V] |
| Muistiinpanot ja historia | Perii käynnin oikeudet | Perii käynnin oikeudet | [V] |
| Käyntimatkat (`visit_trip_legs`) | Perii käynnin oikeudet | Perii käynnin oikeudet | [V] |
| Kuukausiyhteenveto | Ei toteutettu | – | [H] |

Yleiset säännöt [V]:

- Vain aktiivinen käyttäjä, jonka rooli on `admin` tai `worker`.
- Rooli luetaan aina tietokannasta.
- Kutsujan ilmoittamaan rooliin ei luoteta.
- `actor_user_id` (toimija) ja tietueen omistaja (`user_id`) ovat eri käsitteitä.

## 4. Toteutetut korjaukset

1. Kuusi yhteisten tietojen lukufunktiota vaatii nyt `actor_user_id`:n ensimmäisenä parametrina. Jokainen niistä:
   - validoi tunnisteen ennen tietokantayhteyden avaamista
   - tarkistaa käyttäjän `get_active_user()`-funktiolla samalla cursorilla kuin varsinainen haku
   - tekee tarkistuksen ennen kuin yhtään dataa luetaan
   - ei tee commitia ja sulkee yhteyden `finally`-lohkossa
2. `resolve_owner_id()` validoi `user_id`:n ennen vertailua toimijan tunnisteeseen.

## 5. Muutetut palvelufunktiot

| Tiedosto | Ennen | Jälkeen |
|---|---|---|
| `carelog/services/clients.py` | `get_client(client_id)` | `get_client(actor_user_id, client_id)` |
| | `get_clients()` | `get_clients(actor_user_id)` |
| `carelog/services/services.py` | `get_service(service_id)` | `get_service(actor_user_id, service_id)` |
| | `get_services()` | `get_services(actor_user_id)` |
| `carelog/services/trips.py` | `get_trip(trip_id)` | `get_trip(actor_user_id, trip_id)` |
| | `get_trips(client_id)` | `get_trips(actor_user_id, client_id)` |
| `carelog/services/user_validation.py` | `resolve_owner_id`: vertailu ennen validointia | validointi ennen vertailua |

Palautusarvot ovat ennallaan. Tietokantaskeemaan, repositorioihin ja migraatioihin ei tehty muutoksia.

## 6. Autorisointifunktioiden toimintaperiaatteet

Kaikki funktiot ovat tiedostossa `carelog/services/user_validation.py`.

- **`validate_user_id(user_id)`:** käyttää `type(...) is int` -tarkistusta, jolloin `bool` ja `float` hylätään. Tunnisteen on oltava positiivinen.
- **`get_active_user(cursor, actor_user_id)`:**
  - lukee käyttäjän tietokannasta palvelun omalla cursorilla
  - tuntematon käyttäjä → `ValueError`
  - deaktivoitu käyttäjä tai tuntematon rooli → `PermissionError`
- **`is_admin(user)`:** rooli `admin`. Käyttäjän on tultava `get_active_user()`-funktiolta.
- **`check_worker_access(actor, owner_user_id)`:** admin saa käsitellä kaikkien tietueita, worker vain omiaan.
- **`get_owner_filter(actor, user_id)`:** palauttaa SQL-rajauksen. Admin ilman `user_id`:tä saa `None`:n (kaikki), worker aina oman tunnisteensa.
- **`resolve_owner_id(cursor, actor, user_id)`:** määrittää uuden tietueen omistajan. Vain admin voi valita toisen, aktiivisen käyttäjän.

**Ennen–jälkeen-esimerkki (resolve_owner_id):**

```python
# Before: True == 1, so True passed as the actor's own ID unvalidated
if user_id is None or user_id == actor["id"]:
    return actor["id"]

# After: the ID is validated before the comparison
if user_id is None:
    return actor["id"]

validate_user_id(user_id)

if user_id == actor["id"]:
    return actor["id"]
```

**Ennen–jälkeen-esimerkki (get_services):**

```python
# Before: anyone who could call the function read every service
def get_services() -> list[dict]:
    ...
    services = select_services(cursor)

# After: invalid ID fails before the database, unknown/inactive user
# fails before the data is read
def get_services(actor_user_id: int) -> list[dict]:
    validate_user_id(actor_user_id)
    ...
    get_active_user(cursor, actor_user_id)
    services = select_services(cursor)
```

## 7. Resurssien omistajuusmalli

- **`visits.user_id`:** käynnin työntekijä eli omistaja. `created_by_user_id` on luoja (auditointia varten, ei omistajuutta).
- **`expenses.user_id`:** kulun omistaja. Se voi poiketa käynnin työntekijästä.
- **Muistiinpanot, muutoshistoria ja käyntimatkat:** omistajuus seuraa `visits.user_id`:tä JOINin kautta.
- **`trips`:** asiakkaan yhteinen tallennettu reittiehdotus. Taulussa on `client_id` ja `created_by_user_id`, mutta ei `user_id`:tä. `created_by_user_id` on luojan auditointitieto, **ei omistaja**, eikä sitä käytetä autorisoinnissa. Toteutunut ajo tallennetaan `visit_trip_legs`-tauluun, ja se kuuluu käynnin työntekijälle.

## 8. Päivitetyt kutsukohdat

Sovelluskoodissa ei ollut kutsuja muutettuihin lukufunktioihin. `planning.py` käyttää vain käyntifunktioita.

Testien kutsukohdat päivitettiin näihin tiedostoihin:

- `tests/test_clients.py`
- `tests/test_services.py`
- `tests/test_trips.py`
- `tests/test_visits.py`: `get_client` säikeessä
- `tests/test_visit_trips_integration.py`
- `tests/test_database_isolation.py`

Testien tarkoitus säilyi:

- Virheellisen ID:n testit saivat actor-argumentin `1`.
- Tietokantatestit käyttävät `user_ids["worker"]`-tunnistetta. Testeihin, joista se puuttui, lisättiin `user_ids`-fixture.
- Feikkiyhteyttä käyttäviin "closes connection" -testeihin lisättiin `fake_active_user`.

## 9. Tietoturvatestit

Uusia testejä on 164.

**`tests/test_shared_read_authorization.py`, 141 testiä kaikille kuudelle lukufunktiolle.** Yksikkötestit:

- Virheellinen actor (`None`, `True`, `False`, `0`, `-1`, `1.0`, `2.5`, `"1"`, `[1]`, `{}`) hylätään ilman, että tietokantayhteyttä avataan.
- Vanha, actor-parametriton kutsu → `TypeError`.
- Tuntematon käyttäjä, deaktivoitu admin, deaktivoitu worker, tuntematon rooli ja tyhjä rooli hylätään. Repository-funktiota ei kutsuta, ja cursor sekä yhteys suljetaan.
- Aktiivinen admin ja worker sallitaan. Tarkistus ja haku käyttävät samaa cursoria, eikä commitia tehdä.
- Fail secure:
  - yhteyden avaus epäonnistuu
  - käyttäjähaku epäonnistuu
  - autorisointifunktio nostaa poikkeuksen

  Kaikissa tapauksissa repositorya ei kutsuta ja yhteys suljetaan.

Integraatiotestit (PostgreSQL):

- Admin, worker ja toinen worker lukevat toisen käyttäjän luomia yhteisiä tietoja.
- Admin ja worker saavat identtisen tuloksen.
- Tuntematon käyttäjä hylätään kaikissa kuudessa funktiossa.
- Deaktivoitu worker ja deaktivoitu admin hylätään.
- Kesken istunnon deaktivoitu käyttäjä menettää pääsyn: tilaa ei välimuistiteta.
- Arkistoitu asiakas säilyy luettavana ID:llä, mutta piilotetaan listasta (regressio).
- `get_trips` olemattomalle asiakkaalle palauttaa tyhjän listan.

**`tests/test_user_validation.py`, 23 uutta testiä `resolve_owner_id`:lle:**

- `None` ja oma ID palauttavat toimijan tunnisteen.
- Virheelliset arvot (`True`, `False`, `1.0`, `2.0`, `"1"`, `"2"`, `0`, `-1`, `[1]`) hylätään sekä adminille että workerille.
- Worker ei voi valita toista käyttäjää.
- Admin voi valita aktiivisen käyttäjän, mutta ei deaktivoitua tai olematonta (integraatiotesti).

## 10. Testitulokset

| Ajo | Tulos |
|---|---|
| Koko sarja ilman testipalvelinta (`env -u CARELOG_TEST_PG_USER .venv/bin/python -m pytest -q`) | **403 passed, 330 skipped, 0 failed** (0,9 s) |
| Uudet ja muutetut autorisointitestit | 162 passed, 21 skipped |
| `git diff --check` | OK |
| Kerätyt testit yhteensä | 733 (569 + 164) |

**Este:** Claude Coden sandbox ei pääse testipalvelimelle 127.0.0.1:5434 (Connection refused). Kaikki 330 PostgreSQL-testiä ovat siis ajamatta. Tähän kuuluvat migraatio-, käyttöoikeus-, rinnakkaisuus- ja uudet integraatiotestit. **Hyväksymiskriteeri "0 skipped, integraatiotestit ajettu oikeasti" ei vielä täyty.**

Aja testit sandboxin ulkopuolella, kun testipalvelin on käynnissä ja merkitty kertakäyttöiseksi (README → Running Tests):

```bash
python -m pytest -v
python -m pytest -q --durations=20
```

Projektissa ei ole määritelty lint-, tyyppi- tai kattavuustarkistuksia.

## 11. Riippumattoman tietoturvakatselmuksen löydökset

Katselmoinnin teki erillinen agentti lukuoikeuksin. Se kävi läpi kaikki palvelumoduulit ja repositoriot, ei pelkästään muutosta.

- **P0/P1:** ei löydöksiä. Jokainen suojattu luku ja kirjoitus tarkistaa toimijan, lukee roolin tietokannasta ja rajaa yksityiset tietueet SQL:ssä. BOLA/IDOR-aukkoja ei löytynyt.
- **P2 (rajauksen ulkopuolella):** kuka tahansa aktiivinen worker voi muuttaa palveluiden hintoja, arkistoida asiakkaita sekä muokata ja poistaa tallennettuja matkoja.
  - `update_service`-funktiolla muutettu `default_hourly_rate` kopioituu uusiin käynteihin, joten se vaikuttaa laskutukseen.
  - Säännöt ovat hyväksymättömiä, joten niitä ei muutettu. Ks. kohta 14.
- **P3:**
  - Worker voi antaa käynnille oman hintansa (`price`). Kyse on liiketoimintapäätöksestä.
  - Käyttäjäriviä ei lukita operaation ajaksi. Rajoitus on dokumentoitu ja hyväksytty.
  - `complete_visit_record` ja `update_visit_record` lukitsevat rivin uudelleen ilman omistajarajausta. Tämä on turvallista, koska palvelu on jo lukinnut rivin rajauksen kanssa samassa transaktiossa.
  - Varhainen `return False` kirjoitustransaktiossa luottaa siihen, että `close()` peruuttaa transaktion.
  - `select_client` käyttää `SELECT *` -kyselyä.
  - `actor_user_id` on luotettu sisäinen syöte.
- **Tarkistettu, ei ongelmaa:**
  - `None`-rajauksen ohitus
  - "olemassa mutta ei sinun" -tietovuoto
  - liitostietueet (`expense.visit_id`, muistiinpanot, käyntimatkat)
  - TOCTOU ja lukitusjärjestys
  - SQL-injektio: dynaamiset sarakkeet tulevat sallittujen listoilta
  - rollback virhetilanteissa
  - `password_hash` ei vuoda

## 12. Ratkaisujen vaikutukset käytännössä

- Deaktivoitu tai tuntematon käyttäjä ei näe enää myöskään asiakas-, palvelu- tai reittitietoja.
- Kaikki tallennettua dataa käsittelevät palvelufunktiot noudattavat samaa kaavaa: validointi → yhteys → `get_active_user` → operaatio.
- Rajapinta muuttui: tuleva API-kerros välittää `actor_user_id`:n myös yhteisten tietojen hakuihin.
- Suorituskyky: jokainen lukukutsu tekee yhden lisäkyselyn `users`-tauluun pääavaimella.

## 13. Jäljelle jäävät riskit

1. Yhteisten tietojen kirjoitusoikeudet ovat liian laajat (P2), kunnes matriisi hyväksytään.
2. `actor_user_id`:n luotettavuus riippuu kokonaan tulevasta autentikoinnista. Jos API ottaa sen pyynnöstä, kaikki tarkistukset ohittuvat.
3. Kesken operaation tehty deaktivointi ei pysäytä jo käynnissä olevaa operaatiota (P3, dokumentoitu).
4. Integraatiotestejä ei ole ajettu tässä vaiheessa.

## 14. Samulin kanssa hyväksyttävät avoimet käyttöoikeuspäätökset

| Päätös | Nykyinen toteutus | Matriisiluonnos |
|---|---|---|
| Asiakkaan muokkaus (`update_client`) | Aktiivinen käyttäjä | Vain admin |
| Asiakkaan arkistointi (`archive_client`) | Aktiivinen käyttäjä | Vain admin |
| Palvelun lisäys/muokkaus (`add_service`, `update_service`) | Lisäys: vain admin (commit `5b189a0`). Muokkaus: aktiivinen käyttäjä | Vain admin |
| Tuntihinnan muuttaminen | Aktiivinen käyttäjä | Vain admin |
| Tallennettujen matkojen lisäys/muokkaus/poisto (`add_trip`, `update_trip`, `delete_trip`) | Aktiivinen käyttäjä | Ei määritelty: "Omien matkojen hallinta" viittaa todennäköisesti käyntimatkoihin |
| Saako worker antaa käynnille oman hinnan (`price`) | Sallittu | Ei määritelty |
| Kuukausiyhteenvedon näkyvyys | Ei toteutettu | Admin kaikki, worker omat |

Suositus: hyväksytään Admin-rajaus hinnoille ja asiakkaiden muokkaukselle/arkistoinnille. Molemmat ovat yksirivisiä `is_admin`-tarkistuksia ja vastaavat `add_client`-mallia.

## 15. Tulevat API-integraatiovaatimukset

- `actor_user_id` johdetaan vain palvelimella varmennetusta identiteetistä. Sitä ei koskaan oteta body-, path- tai query-kentästä (API v1.1, kohta 6).
- Poikkeusten muunnos HTTP-koodeiksi:
  - validoinnin `ValueError` → 422
  - "User not found" toimijalle → 401 (tunnistettu identiteetti ei vastaa käyttäjää)
  - `PermissionError` → 403
  - `None`/`False`/"Visit not found" → 404
  - Kaikkia `ValueError`-poikkeuksia ei saa käsitellä samalla koodilla.
- Virheviestit eivät saa paljastaa SQL:ää, tunnuksia tai asiakastietoja.
- `GET /clients`, `GET /services`: kutsu `get_clients(actor_user_id)` ja `get_services(actor_user_id)`.

## 16. Tulevat serverless-arkkitehtuuriin liittyvät huomiot

- Autorisointi on tilaton. Rooli ja aktiivisuus luetaan jokaisessa kutsussa tietokannasta, eikä käyttäjätilaa säilytetä globaaleissa muuttujissa. Tämä sopii Lambdan kertakäyttöisiin tai uudelleenkäytettyihin suoritusympäristöihin.
- Jokainen palvelukutsu avaa ja sulkee oman yhteytensä. Lambdassa tämä voi kuormittaa tietokantaa. Yhteyksien hallinta (esim. RDS Proxy tai Data API) on päätettävä Aurora-tuotteen valinnan yhteydessä. Arkkitehtuuria ei muutettu tässä vaiheessa.
- Aurora DSQL ja Aurora PostgreSQL Serverless v2 ovat eri tuotteita. `docs/aurora_dsql_compatibility.md` kertoo, että DSQL:ssä `SELECT ... FOR UPDATE` ei lukitse rivejä (konflikti näkyy virheenä 40001 commitissa) eikä triggereitä tueta. Käyntien omistajuuden ja tilan rinnakkaisuussuojat sekä muistiinpanohistoria nojaavat näihin, joten ne on suunniteltava uudelleen, jos tuotteeksi valitaan DSQL.
- Tietokantayhteyden asetukset luetaan nyt `.env`-tiedostosta. Lambdassa niiden pitää tulla esimerkiksi Secrets Managerista tai IAM-autentikoinnista. Muutos kuuluu tietokantakerrokseen, ei palveluihin.
