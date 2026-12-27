# Hypatia Databases

This repository is the default signature-database server of **[Asclépios AV](https://github.com/Jdont9/Asclepios)** (`fr.jd.asclepios`), my fork of the FOSS Android malware scanner [Hypatia](https://github.com/MaintainTeam/Hypatia). It hosts the ClamAV-style signature databases, their GPG signatures, the signed whitelist and stalkerware Bloom filters, and the code that generates all of them.

It is a fork of [MaintainTeam/HypatiaDatabases](https://codeberg.org/MaintainTeam/HypatiaDatabases) with its own generation pipeline, its own signing key (`B93D98077D1C`) and several databases upstream does not publish (whitelist, extended delta, rebuilt Divest domain list).

## Structure

- The `main` branch (this one) contains the generation code and workflows:
  - [`.github/workflows/generate_stable.yml`](.github/workflows/generate_stable.yml): daily generation of the stable databases (cron 01:00 UTC).
  - [`.github/workflows/generate_extended.yml`](.github/workflows/generate_extended.yml): weekly generation of the extended MD5 database (cron Monday 03:00 UTC).
  - `compare_divest.yml` / `check_divest_sources.yml`: maintenance workflows for the Divest domain list.
  - [`src/.../App.java`](src/main/java/org/maintainteam/hypatiadatabases/App.java): the generator, a fork of Divest Mobile's database tool.
  - [`tools/`](tools): Python helpers (`build_manifest.py`, `fdroid_hashes.py`, `stalkerware_indicators.py`, `build_divest_domains.py`, `check_divest_sources.py`, `fetch_extra_domains.py`, `fetch_public_warnings.py`, `zip_only_coverage.py`).
  - [`static/`](static): self-test canary files shipped inside the databases.
- The `unsigned` branch holds the generated databases before signing.
- The `gh-pages` branch holds the signed databases, deployed and served to the app over GitHub Pages.

## Databases

### Hash databases
Built from ClamAV's `main`/`daily` signatures (unpacked with `sigtool`) plus these sources:

### General Sources
- [ESET Indicators of Compromise (IOC's)](https://github.com/eset/malware-ioc)
- [ThreatView Malware Databases](https://threatview.io/)
- [ThreatFox](threatfox.abuse.ch) and [Malware Bazaar](https://bazaar.abuse.ch/) (both need a free abuse.ch auth key; a rolling fallback cache in GitHub Actions cache keeps the accumulated hashes if a download fails)
- [CyberCure](https://www.cybercure.ai/)
- [SaneSecurity](https://sanesecurity.com/)
- [Signature Base](https://github.com/Neo23x0/signature-base)
- [MalShare](https://malshare.com/) (API, accumulated daily; needs the `MALSHARE_KEY` secret)
- [Zscaler ThreatLabz IOCs](https://github.com/threatlabz/iocs) (MIT)

### Specific Sources
- [Stalkerware IOCs](https://github.com/AssoEchap/stalkerware-indicators) (sample hashes in the signature databases, plus package names and signing certificates in `hypatia-stalkerware-bloom.bin`, see `tools/stalkerware_indicators.py`) — used by Asclépios AV's stalkerware detection
- [Covid-19 IOCs](https://github.com/avast/covid-19-ioc)
- [Citizen Lab malware indicators](https://github.com/citizenlab/malware-indicators) (CC BY-NC-SA 4.0)
- [Targeted Threats](https://github.com/botherder/targetedthreats) (extended database)

### Domain Sources
- Divested Computing Group's [Domain Blocklists](https://divested.dev/pages/dnsbl), rebuilt from living sources listed in `divest-sources.txt` (~77 lists) with `tools/build_divest_domains.py`; `divest.zip` keeps a snapshot of the original `.mhtml` list and `compare_divest.yml` / `check_divest_sources.yml` verify the rebuild against it (`zip_only_coverage.py` covers entries that exist only in the zip)
- [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) (active phishing domains)
- [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists)
- [URLhaus hostfile](https://urlhaus.abuse.ch/api/) (abuse.ch)

- [Meta Threat Research](https://github.com/meta/threat-research) (MIT), static cleaned copy in `divest-static/meta.txt`
- Triada / Keenadu indicators from [Securelist](https://securelist.com/keenadu-android-backdoor/118913/) ([Triada](https://securelist.com/triada-trojan-modules-analysis/116380/)) and [Sophos](https://www.sophos.com/en-us/blog/android-devices-ship-with-firmware-level-malware): static copies in `static/firmware-backdoors.md5` and `divest-static/firmware-backdoors.txt`
- [CERT Polska Warning List](https://cert.pl/en/warning-list/)
- [FSMA warnings](https://www.fsma.be/en/warnings) (source: FSMA, Belgium, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/); only domain names are extracted)

Extra domain sources (HaGeZi, Phishing.Database, URLhaus, MVT, Avast, Infosec, Citizen Lab, CERT Polska, FSMA) are filtered against an allowlist (Tranco top 10k + MISP warninglists) before being merged. The Divest list is not filtered.

## Whitelist (known-good files)

Asclépios AV also downloads an optional signed whitelist, `hypatia-whitelist-sha256-bloom.bin` (+ `.sig`), documented in [WHITELIST.md](WHITELIST.md):

- SHA-256 of whole APK files as they sit on the device (F-Droid `index-v2.json` via `tools/fdroid_hashes.py`, IzzyOnDroid, NSRL, etc.).
- Guava `BloomFilter` with a false-positive rate of 1e-9 or lower, built after removing every hash that is present in the malware databases.
- Optional: a server without it just logs a 404, and users can turn it off in the app.

## Extended database

`generate_extended.yml` produces an MD5 **delta** database: extended mode of the generator dedupes its output against the current standard `hypatia-md5-bloom.bin` fetched from the `unsigned` branch, so the result only contains signatures not already in the stable database. The app adds it on top of the standard one.

## Generation

The databases are generated daily on GitHub's CI (JDK 21, Maven). A fork of Divest Mobile's [database generator](src/main/java/org/maintainteam/hypatiadatabases/App.java) sorts the raw hash files, aggregates them, applies ClamAV false-positive exclusions, and builds the Bloom Filters. A concurrency group prevents two runs in parallel (abuse.ch cache, gh-pages deployment, cache commits). GitHub Pages then serves the published files.

## Anti-rollback manifest

Every database file is signed on its own, so an attacker could replay an old set of files that still carry valid signatures. To prevent it, each generation also publishes a signed manifest (`tools/build_manifest.py`): `hypatia-manifest.txt` (+ `.sig`) for the stable databases and `hypatia-extended-manifest.txt` (+ `.sig`) for the extended one. It holds a `sequence` number (UTC epoch seconds of the generation) and the SHA-256 of every database file. The app refuses a manifest older than the last one it accepted and any database file that does not match the manifest. Both manifests are signed by the same step as the databases (binary `.sig`, same key). Servers that do not publish a manifest keep working, but once a server has published one the app no longer accepts its absence.

## Contribution

I am always looking for new sources to add to my databases, so if you come across one that you believe could work, please either create an issue with the link to the source, and its copyright, or if you can, submit a pull request to add it to the GitHub Actions file.

If adding a new source, the general process is:
1. Download the source to the `/various/vendor` directory.
2. Process the file(s) to extract the hashes, and if applicable the malware description.
3. Combine the name and hash (`hash:0:name/description`) and add them to a file with the appropriate extension.
4. Move the resulting file to the `/raw/vendor` directory.

For whitelist hashes, see the sources listed in [WHITELIST.md](WHITELIST.md) (F-Droid is the best source; there is no public list of Google Play APK hashes).
