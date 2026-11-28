# CyberShark Detection — Quality Metrics Guide (`GET /api/v1/detection-engine/metrics`)

- $\text{Precision} = \frac{TP}{TP + FP}$
- $\text{Recall} = \frac{TP}{TP + FN}$
- $\text{F1} = \frac{2 \times \text{Precision} \times \text{Recall}}{\text{Precision} + \text{Recall}}$
- Also tracks `falsePositiveRate`, `duplicationRate`, and `dispositionCoverage` across persisted `ModelFeedbackModel` and `AlertModel` records.
