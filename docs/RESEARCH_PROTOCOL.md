# Research and evaluation protocol

## Research question

Does combining contextual language models with sender, URL, authentication and behavioral evidence improve email threat triage over text-only machine-learning baselines, while maintaining an acceptable false-positive rate and calibration?

## Dataset requirements

- Use only corpora whose current license/terms and privacy conditions have been reviewed and recorded in `data/datasets/manifest.template.json`.
- Preserve source, record version, download date, checksum, citation, label mapping and any source restrictions.
- Keep synthetic and real messages separately tagged; report them separately.
- Remove exact duplicates and review near-duplicates. Avoid message/template leakage across splits.
- Prefer campaign-aware or chronological holdouts. If the source lacks these fields, disclose the random stratified split limitation.
- Split training/validation/test before any threshold selection. Do not tune using the final test set. The automated ML trainer selects the serialized baseline using cross-validation macro-F1; held-out test metrics are reported separately.
- Consider class imbalance, source/domain bias, language, age of corpus and changes in attack tactics.

## Experiments / ablation

1. TF-IDF + classical ML (Logistic Regression, Linear SVC, Naive Bayes, Decision Tree, Random Forest, Extra Trees, KNN, optional XGBoost and LightGBM).
2. LSTM.
3. BiLSTM.
4. Fine-tuned DistilBERT.
5. Best text model + content/BEC indicators.
6. Text model + URL/sender/header intelligence.
7. Full GuardianRisk-X with all available signals.

Use identical train/validation/test partitions for comparable models. Document model versions, hyperparameters, tokenizer, random seeds, hardware, run time and artifact checksums.

## Metrics

- Precision, recall, F1 for malicious class.
- PR-AUC and ROC-AUC.
- Confusion matrix and false-positive rate on legitimate email.
- Brier score and calibration curve for probabilistic models.
- Threshold-specific precision/recall and manual-review rate.
- Mean/median inference latency, throughput and peak memory.
- Model size and resource cost.
- Performance by source, campaign, language and attack category where sample sizes allow.

## GuardianRisk-X validation

- Record all feature definitions, normalization rules, missing-data handling and weights.
- Compare equal weighting, domain-expert initial weights and validation-optimized weights.
- Calibrate thresholds only on validation data; lock them before final test evaluation.
- Run ablation to quantify the contribution of each signal family.
- Evaluate model disagreement, incomplete metadata and uncertainty handling.
- Do not interpret the heuristic score as a calibrated probability until calibration is demonstrated.

## Reporting rules

- Never call the supplied SMS dataset an email dataset.
- Never claim performance based on synthetic smoke-test data.
- Report dataset dates and known weaknesses.
- Keep source dataset licenses and citations in the final report.
- Report negative findings and false positives, not only the best F1/accuracy.
