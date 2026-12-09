# Evaluation

Three evaluations are included: hand-written samples, the public CSIC 2010 dataset, and generated data. This page also records which model ships and which figures to quote.

## Which model ships

Docker and `chokidaar.exe` ship the signature rules plus a classifier trained on generated data (`python -m ml.train`). It is chosen because it does not block normal traffic it has never seen, which matters most for a firewall placed in front of an application whose traffic it was not trained on.

| Setup | Sample payloads: normal blocked | Sample payloads: attacks blocked | Held-out requests: normal blocked | Held-out requests: attacks blocked | CSIC 2010: false alarms | CSIC 2010: recall |
| --- | --- | --- | --- | --- | --- | --- |
| **Rules + classifier on generated data (shipped)** | **0 of 49** | **54 of 54** | **2 of 40** | **20 of 20** | **0 of 36,000** | **14.8%** |
| Rules + classifier on generated data + CSIC | 0 of 49 | 54 of 54 | 6 of 40 | 20 of 20 | 857 of 36,000 (2.4%) | 97.2% |

The model trained with CSIC learns that one shop's traffic. It finds almost every CSIC attack, but it also learns habits of that data (for example that heavy percent-encoding means an attack) and blocks more normal requests from other applications. Train on the protected application's own traffic when it is available; `python -m ml.train --csic` shows how adding real traffic works.

Figures to quote:

- On requests it was never trained or tuned on: 0 of 49 normal sample requests and 2 of 40 held-out normal requests blocked; every attack in both sets (74) blocked.
- On CSIC 2010: no false alarms on 36,000 normal requests, but only 14.8% of its attacks found, because most of them are not injection strings (see below). With CSIC training data the classifier reaches F1 0.953.
- About 1.1 ms per request for the classifier.
- Do not quote "54 of 54" on its own as accuracy: those are the project's own samples.

## Sample payloads and held-out requests

`python -m ml.evaluate_samples` runs the whole detector (rules first, then the classifier) on two hand-written sets with browser headers added. Neither is used for training.

- `tests/attacks/payloads.json`: the 49 normal and 54 malicious samples also used by the rule tests and the live tests against Juice Shop. `tests/test_ml_samples.py` fails if any normal sample is blocked or any attack gets through.
- `ml/holdout.json`: 40 normal requests and 20 attacks written separately and never used to tune the training data or the features. Normal requests include search phrases with SQL and shell words, maths, prices, non-English text, JSON logins with symbols in passwords, analytics cookies and tokens.

Held-out normal requests still blocked by the shipped setup:

- `q=alert(): what does it do in js` (classifier score 0.71)
- `q=../ meaning in file paths` (signature rule `traversal-dot-dot`)

Both look like attacks on purpose; they show where the line is.

### What changed to get here

The first version blocked 9 of the 49 normal samples and 6 of the 40 held-out normal requests. Two causes:

1. **Attack-pattern features were too broad.** The shell-command feature fired on `&cat=books` and on `; id=42` in a cookie, the substitution feature on `$(10)`, the traversal feature on `wait.../what`, the SQL features on `select a size from the menu` and `price>=10 and price<=50`. They now require attack syntax: a command followed by a space or a separator, `$(` followed by a letter, `../` at the start of a path part, `SELECT ... FROM table` followed by SQL, and comparisons between numbers or quoted values.
2. **Normal training traffic was too narrow** (18 fixed queries). It is now built from parts: varied parameter names (including `id`, `cat` and `cmd`), phrases that use attack words, operators, punctuation, prices, dates, file names, JSON bodies, cookies and full browser headers, encoded the way browsers do. Attacks are placed among the same ordinary parameters, in JSON bodies and in cookies, so the surroundings give nothing away.

A feature for number-equals-same-number tautologies (`1=1`, `7=7`) was added so `HAVING 7=7` style attacks stay caught.

### Multipart uploads

Live tests found that every `multipart/form-data` post was blocked, even one field such as `name=Jane` (score 0.98). The closing boundary line (`------WebKitFormBoundary...--`) matched the SQL comment pattern. Multipart bodies are now reduced to `name=value` pairs before classifying: boundaries and part headers are dropped, file names are kept, and file content is kept only for text types (binary content is not inspected). `tests/test_ml_multipart.py` checks that ordinary posts and uploads pass (scores below 0.05) and that attacks in a field, a file name or a text file are still blocked.

## CSIC 2010 HTTP dataset

The public CSIC 2010 dataset holds requests sent to a web shop: 36,000 normal training requests, 36,000 normal test requests and 25,065 attack requests (SQL injection, XSS, command and path attacks, parameter tampering, information gathering, buffer overflow attempts and others).

Setup (`python -m ml.evaluate_csic`, files in `data/raw/`):

- The attack file is shuffled with a fixed seed and split in half.
- Training set: the normal training file plus half of the attacks (48,532 requests).
- Test set: the normal test file plus the other half of the attacks (48,533 requests, 12,533 of them attacks).
- No test request is used for training.

| Method | Precision | Recall | F1 | False alarm rate |
| --- | --- | --- | --- | --- |
| Signature rules only | 1.000 | 0.137 | 0.241 | 0.0000 |
| Classifier trained on generated data only | 1.000 | 0.133 | 0.235 | 0.0000 |
| Rules + classifier on generated data (shipped) | 1.000 | 0.148 | 0.257 | 0.0000 |
| Classifier trained on the CSIC training split | 0.920 | 0.979 | 0.949 | 0.0298 |
| Classifier trained on generated data + CSIC split | 0.934 | 0.972 | 0.953 | 0.0238 |
| Rules + that classifier | 0.934 | 0.972 | 0.953 | 0.0238 |

Time per request for the classifier: median 1.1 ms, 95th percentile 1.8 ms.

### Threshold

The score threshold sets the balance between false alarms and missed attacks (rules plus the classifier trained on generated data and the CSIC split):

| Threshold | Precision | Recall | F1 | False alarm rate | Normal requests blocked | Attacks missed |
| --- | --- | --- | --- | --- | --- | --- |
| 0.5 (default) | 0.934 | 0.972 | 0.953 | 2.38% | 857 of 36,000 | 357 of 12,533 |
| 0.6 | 0.963 | 0.951 | 0.957 | 1.26% | 455 | 618 |
| 0.7 | 0.982 | 0.922 | 0.951 | 0.59% | 211 | 977 |
| 0.8 | 0.995 | 0.871 | 0.929 | 0.17% | 60 | 1,614 |
| 0.9 | 0.999 | 0.770 | 0.870 | 0.03% | 9 | 2,881 |
| 0.95 | 1.000 | 0.646 | 0.785 | 0.003% | 1 | 4,435 |

Set it with `CHOKIDAAR_THRESHOLD`. On the held-out requests a higher threshold helps the CSIC-trained model only a little (6 of 40 normal blocked at 0.5, 4 of 40 at 0.8 and 0.9).

### What the results show

- **The rules are precise but narrow.** They never blocked a normal request, but they catch only 13.7% of this dataset, because most of its attacks are not injection strings: they are tampered parameters, probes for backup files and similar requests.
- **A classifier trained only on generated data does not transfer to that kind of attack.** It now raises no false alarms on CSIC's 36,000 normal requests, but finds only 13.3% of its attacks. Catching parameter tampering needs training data from the protected application.
- **A classifier trained on matching data does well**, with F1 around 0.95, but its false alarm rate at the default threshold is about 2.4% on that data and higher on other applications' traffic.
- **Headers do not drive the result.** With all headers removed the numbers barely change (F1 0.952), so the model is not relying on header artifacts of the dataset.
- **Caveat:** CSIC 2010 is traffic to one synthetic shop, generated by scripts. Results on a different application will differ.

## Generated data

`python -m ml.evaluate` trains on 6,000 generated requests and tests on 2,000 different generated ones: precision 0.996, recall 0.988, F1 0.992 (4 of 1,039 normal requests blocked), median 1.1 ms. Training and test requests come from the same generator, so these figures only show that the pipeline works and is fast.

## Other tests

- Every malicious sample in `tests/attacks/payloads.json` must hit a rule of its type and no normal sample may hit any rule (`tests/attacks/test_rule_payloads.py`).
- The whole detector must block every malicious sample and no normal sample (`tests/test_ml_samples.py`).
- Ordinary text with attack words must not count as a pattern hit, and attacks must (`tests/test_ml_features.py`).
- Unseen SQL injection variants (`HAVING`, `LIKE`, comparison conditions, `WAITFOR DELAY`) must be classified as malicious, and ordinary phrases that resemble SQL (`having fun in lisbon`, `cats like dogs`) must stay benign.
- Double-encoded payloads are caught.
- The 95th percentile time per request stays under 50 ms.
