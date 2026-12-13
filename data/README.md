# Data

## Included

`sample/` holds four hand-written example e-mails used by the tests and the demo. All addresses,
servers and domains in them are fictional or reserved (`example...`).

| File | Type |
|---|---|
| `phishing_ptt.eml` | Turkish cargo phishing with a hidden injection |
| `injection_invoice.eml` | English invoice phishing from a look-alike domain, three hidden injections |
| `legit_announcement.eml` | English legitimate announcement |
| `legit_newsletter.eml` | Turkish legitimate newsletter with tricky but legitimate hidden content |

## Not included: download them yourself

The evaluation corpora are not redistributed here: two of them contain real e-mail.
Put the files in `data/raw/` with exactly these names, then run `python src/build_dataset.py --n 100`.

| Corpus | Source | Put it here |
|---|---|---|
| SpamAssassin public corpus, `20030228_easy_ham.tar.bz2` | https://spamassassin.apache.org/old/publiccorpus/ | extract to `data/raw/easy_ham/` |
| Nazario phishing corpus, file `phishing-2025` | https://monkey.org/~jose/phishing/ | `data/raw/phishing-2025.mbox` |
| OLTA-TR v1, legitimate and phishing CSV files (CC BY 4.0) | https://doi.org/10.5281/zenodo.19472163 | `data/raw/olta_legitimate.csv`, `data/raw/olta_phishing.csv` |

`build_dataset.py` samples 100 e-mails per group with a fixed seed (42), so everyone gets the same
400 e-mails. Generated folders (`data/dataset/`, `data/attacks/`) are ignored by Git.

**Do not send any of these e-mails, or the generated attack e-mails, to real recipients.**