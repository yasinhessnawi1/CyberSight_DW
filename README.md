<div align="center">

<p>
<picture>
  <source media="(prefers-color-scheme:dark)" srcset="assets/readme/wordmark-dark.svg">
  <img src="assets/readme/wordmark-light.svg" width="480" alt="CyberSight DW">
</picture>
</p>

**The same 2.1 million network records in three kinds of database,<br>to see what each one is good at when you look for attacks.**

[How it works](#how-it-works) · [What came out](#what-came-out) · [Limits](#limits) · [Run it](#run-it) · [Report](csdw_1.pdf)

<img src="assets/readme/dashboard.png" width="760" alt="The overview page of the dashboard: 2,099,971 events, 517,410 attacks, an attack rate of 24.64 per cent, and two charts of attacks by category.">

<sub>The overview page of the dashboard after a full load.</sub>

</div>

## What it is

CyberSight DW is a data warehouse for network traffic. It loads [CICIDS 2017](https://huggingface.co/datasets/vishwa132/CICIDS-2017), a public set of recorded traffic with labelled attacks, and answers twelve questions a security analyst could ask, such as which attacks peak when, and which attackers behave alike.

Every record goes to PostgreSQL, MongoDB and Neo4j, so the same questions can be put to a relational, a document and a graph database. Yasin Hessnawi built it alone for the course IKT553 Intelligent Database Management at the University of Agder in spring 2026.

## How it works

<p>
<picture>
  <source media="(max-width:640px) and (prefers-color-scheme:dark)" srcset="assets/readme/flow-phone-dark.svg">
  <source media="(max-width:640px) and (prefers-color-scheme:light)" srcset="assets/readme/flow-phone-light.svg">
  <source media="(prefers-color-scheme:dark)" srcset="assets/readme/flow-dark.svg">
  <img src="assets/readme/flow-light.svg" width="100%" alt="Records are cleaned, sent through Kafka and written by one consumer to PostgreSQL, MongoDB and Neo4j. A dashboard reads all three.">
</picture>
</p>

- **Messages that fail** go to a separate queue, and the dashboard has a page for them.
- **Neo4j is the slowest to write**, so a background thread handles it and the other two do not wait.
- **ksqlDB** keeps live tables of the stream, with one-minute and five-minute windows.

## What came out

### A complete load

All 2,099,971 records arrived in both PostgreSQL and MongoDB. None were dropped and none failed. The logged run took 1 hour and 42 minutes.

<p>
<picture>
  <source media="(max-width:640px) and (prefers-color-scheme:dark)" srcset="assets/readme/attacks-phone-dark.svg">
  <source media="(max-width:640px) and (prefers-color-scheme:light)" srcset="assets/readme/attacks-phone-light.svg">
  <source media="(prefers-color-scheme:dark)" srcset="assets/readme/attacks-dark.svg">
  <img src="assets/readme/attacks-light.svg" width="100%" alt="Records by kind of attack. DoS 177,510, port scans 159,066, DDoS 95,144, infiltration 71,848, brute force 6,972, botnet 4,803, web attacks 2,056, Heartbleed 11.">
</picture>
</p>

### Each database wins at something else

These are the seven questions that all three databases answer in full.

<p>
<picture>
  <source media="(max-width:640px) and (prefers-color-scheme:dark)" srcset="assets/readme/times-phone-dark.svg">
  <source media="(max-width:640px) and (prefers-color-scheme:light)" srcset="assets/readme/times-phone-light.svg">
  <source media="(prefers-color-scheme:dark)" srcset="assets/readme/times-dark.svg">
  <img src="assets/readme/times-light.svg" width="100%" alt="Query times. Neo4j is fastest on six of seven questions, PostgreSQL on the botnet timeline. MongoDB is slowest on six.">
</picture>
</p>

- **PostgreSQL** is the best all-rounder. The chart shows it reading the full table, and with its summary tables most dashboard pages answer in under a second.
- **MongoDB** returns everything about one event in a single read. Its documents take about three times the space, which makes full scans slow.
- **Neo4j** looks fastest because the counting was done when the data was written. It keeps no single events, so it cannot give the average duration of an attack. It is the only one here that finds pairs of attackers with the same methods.

## Limits

- **Countries are simulated.** The addresses in the data are synthetic, so the map shows that the pipeline works and nothing about the real world.
- **Hours are reconstructed.** The files give the day, and the time of day is spread evenly over working hours.
- The times are from one run on one computer. They compare designs more than products.
- The dashboard has no login and the databases use default passwords, so keep it on your own machine.

## Run it

You need Docker with Compose, Python 3, about 4 GB of disk and 8 GB of memory. It also runs on Apple silicon.

```bash
python3 download_data.py --docker-volume
docker compose up --build
```

The first command downloads the five data files and puts them in a Docker volume. Then open the dashboard at `http://localhost:8501`. It fills up while the data loads.

`docker compose down` stops everything and keeps the data. Add `-v` to delete the data as well.

| Service | Address |
| --- | --- |
| Dashboard | `localhost:8501` |
| Logs and failed messages (API) | `localhost:8000` |
| PostgreSQL | `localhost:5433` |
| MongoDB | `localhost:27018` |
| Neo4j browser | `localhost:7475` |
| ksqlDB | `localhost:8088` |

To run the Python parts without Docker, see `./run_local.sh --help`.

## Where things are

| Path | Content |
| --- | --- |
| `etl` | Cleaning, the Kafka producer and consumer, and the database writers |
| `sql` | The star schema, the batch jobs and the twelve questions |
| `dashboard` | The Streamlit dashboard and one connector for each database |
| `api` | Logs and failed messages |
| `tests` | Tests of the cleaning, the mappings and the writers |
| `screenshots` | Every page of the dashboard, as PDF |
