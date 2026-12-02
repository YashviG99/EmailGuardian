# EmailGuardian AI — dataset source register

**Do not treat a public URL as proof that every message may be redistributed.** Review the source record's current Rights/License field, original corpus terms, citation requirements, privacy notices and institutional policy before downloading or using a dataset. Do not commit raw corpora to Git.

| Dataset/source | Intended role | Provenance / license note | Status |
|---|---|---|---|
| [Phishing Email Curated Datasets, Zenodo 8339691](https://zenodo.org/records/8339691) | Historical legitimate/spam/phishing-labelled email corpora including CEAS 2008, Enron, Ling, Nazario, Nigerian fraud, SpamAssassin and TREC | Zenodo record lists 11 corpora spanning 1995–2022 and requests two research citations. Its visible Rights/License field is blank in the current record view. Confirm current rights and constituent-corpus terms before use. Labels may mean spam/unsolicited rather than confirmed phishing. | Candidate; rights/privacy review required |
| [Enron Email Dataset, CMU](https://www.cs.cmu.edu/~enron/) | Legitimate/business communication language | CMU explicitly asks researchers to be sensitive to people represented. The page notes corpus integrity problems and, in 2026, reports concerns about mailbox impersonation. Use only after integrity/privacy review; not a threat-labelled corpus by itself. | Candidate; privacy and integrity review required |
| [SpamAssassin public corpus](https://spamassassin.apache.org/old/publiccorpus/) | Historical spam/ham examples | The publicly available corpus dates from 2002–2005. Review README and source-message terms; historical spam is not representative of current phishing/BEC. | Candidate; rights review required |
| [Phishing validation emails v3, Zenodo 23954793](https://zenodo.org/records/23954793) | Independent validation set | Published Nov 4, 2026. Record describes 2,000 labelled English email-body texts; 95% generated from templates and 100 real messages. Companion metadata includes template IDs for group-aware evaluation. Rights/License field must be checked. Keep real and synthetic results separate. | Recommended holdout candidate; license review required |
| [Phishing-Email-Detection-Dataset, Zenodo 17314806](https://zenodo.org/records/17314806) | Additional merged-corpus experiment | Published Oct 10, 2025; includes merged/balanced files from nine public corpora (large download). Review record license and upstream provenance; audit duplicates and source artifacts before combining with other corpora. | Optional; rights and leakage review required |
| Supplied `data/dataset/dataset.csv` | Legacy baseline only | 5,572 SMS-style messages (`Category`, `Message`), not a real email corpus. | Included; not email-security validation |

### Confirmed file names in Zenodo 8339691

`CEAS_08.csv`, `Enron.csv`, `Ling.csv`, `Nazario.csv`, `Nazario_5.csv`, `Nigerian_5.csv`, `Nigerian_Fraud.csv`, `SpamAssasin.csv`, `TREC_05.csv`, `TREC_06.csv`, `TREC_07.csv`. The file `SpamAssasin.csv` intentionally uses that spelling in the record.

The curated CSV schema is commonly `sender, receiver, date, subject, body, urls, label`; the `urls` column may be only a binary indicator, not actual URL strings. This project's text model uses subject/body and treats numeric `label=1` as malicious and `label=0` as legitimate. Verify this convention for each source before training.

## Required dataset governance

1. Save the exact source URL, download date, record version, license text, citation, SHA-256 checksum and any access restrictions in a dataset manifest.
2. Keep source corpora in `data/raw/` (gitignored); keep only scripts, manifests and derived non-sensitive metrics in version control.
3. Do not render raw email HTML in the browser. Treat links and attachments as hostile.
4. Redact addresses, names, phone numbers, tokens and other personal data where possible; restrict access to raw corpora.
5. Keep synthetic and real email records separately identifiable and report them separately.
6. Remove exact duplicates; review near-duplicates and campaign/thread leakage before splitting.
7. Prefer campaign-aware or time-aware train/validation/test partitions. If the source has no campaign/time metadata, disclose that limitation.
8. Never claim generalization to current real-world phishing based only on historical corpora or SMS-derived data.
