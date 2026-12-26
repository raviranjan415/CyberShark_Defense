# AI Evaluation Matrix, Datasets, Abstention & Governance Report (B19)

- **Holdout Split Confusion Matrix Observed (`GET /api/v1/ai/performance?datasetSplit=holdout`):**
  - TP=`16`, FP=`4`, TN=`12`, FN=`4`, Abstentions (`Insufficient Evidence`)=`4`
  - **Precision:** `0.8` | **Recall:** `0.8` | **Specificity:** `0.75` | **F1:** `0.8` | **Abstention Rate:** `0.1`
- **Model Promotion & Rollback Lifecycle:** Versioned dataset snapshot created -> candidate `3.2.0-rc1` evaluated -> human admin approved (`APPROVED_PROMOTED`) -> rolled back safely (`ROLLED_BACK`). External OpenAI/Gemini/Anthropic cloud inference remains **UNTESTED / BLOCKED** without customer API keys; local grounded path executed cleanly without blocking SIEM operations.
