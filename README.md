# EmailGuardian AI
### Beyond Spam Detection — Intelligent Email Threat Investigation

EmailGuardian AI is an extensible email-security platform designed to investigate suspicious emails, identify potential phishing and spam threats, analyze URLs and attachments, assess sender behavior, and explain security findings.

Unlike a basic spam classifier, EmailGuardian AI combines multiple security signals to provide a more comprehensive view of potential email threats.

It includes a modern React dashboard, FastAPI backend, explainable risk-scoring engine (GuardianRisk-X), machine-learning and deep-learning training pipelines, optional threat-intelligence integrations, batch processing, database persistence, and Docker deployment support.

> **Project status:** This is a development and deployment-preparation release. A trained, production-ready email-classification model and a live cloud deployment are not included by default. The original dataset is SMS-derived and must not be treated as an email dataset. Train and evaluate models using a suitable, rights-reviewed email corpus before enabling model-based email predictions.

---

## 1. Key Features

| Feature | Description |
|---|---|
| Email Investigation | Analyze email content and identify suspicious indicators. |
| GuardianRisk-X | Explainable evidence-fusion risk-scoring engine. |
| URL Analysis | Examine URL structure and suspicious characteristics. |
| Threat Intelligence | Optional integration with external reputation providers. |
| Attachment Analysis | Static file-signature and hash-based checks. |
| Batch Processing | Process multiple emails using background jobs. |
| Campaign Detection | Group similar emails using similarity-based analysis. |
| Sender Analysis | Examine sender information and behavioral indicators. |
| Explainable AI | Provide evidence-based explanations and model contributions where available. |
| User Authentication | Registration, login, and protected user-specific features. |
| Scan History | Store and review previous investigations. |
| Feedback System | Collect human feedback for future model improvement. |
| Admin Dashboard | Review feedback and model-management information. |
| Docker Support | Run the application services using Docker Compose. |

### Technology Stack

**Frontend**
- React.js
- TypeScript
- Vite

**Backend**
- Python
- FastAPI
- SQLAlchemy
- Alembic

**Database and Background Processing**
- PostgreSQL
- Redis
- Celery

**Machine Learning and AI**
- Scikit-learn
- PyTorch
- Transformers
- SHAP and LIME (optional)

**Deployment and Development**
- Docker
- Docker Compose
- GitHub Actions

---

## 2. Project Architecture

```text
EmailGuardian-AI/
│
├── emailguardian/             # Main backend application
│   ├── api.py                 # FastAPI application
│   ├── risk.py                # GuardianRisk-X risk engine
│   ├── datasets.py            # Dataset processing
│   ├── train_email_models.py  # ML training pipeline
│   ├── dl/                    # Deep learning modules
│   ├── intelligence/          # Email and threat analysis
│   ├── services/              # External integrations
│   ├── db/                    # Database configuration
│   ├── workers/               # Celery background workers
│   └── monitoring/            # Monitoring utilities
│
├── frontend/                  # React + TypeScript frontend
│
├── data/                      # Dataset-related files
│   ├── dataset/
│   ├── datasets/
│   └── raw/
│
├── scripts/                   # Utility and training scripts
│
├── migrations/                # Database migrations
│
├── artifacts/                 # Generated model artifacts
│
├── docs/                      # Technical documentation
│
├── tests/                     # Automated tests
│
├── legacy_streamlit_app.py    # Original Streamlit application
├── docker-compose.yml
├── Dockerfile
├── requirements.txt
├── requirements-dl.txt
├── .env.example
└── README.md
```

---

# 3. System Requirements

Before installing the project, make sure you have the following:

| Software | Purpose |
|---|---|
| Python 3.11 | Backend development |
| Node.js and npm | Frontend development |
| Git | Source-code management |
| Docker Desktop | Optional containerized execution |
| VS Code | Recommended code editor |

Recommended:
- Python 3.11 for the documented Windows setup.
- Node.js LTS.
- Docker Desktop with the WSL2 backend on Windows.
- At least 8 GB RAM for basic local development. Model training may require considerably more.

Check your installed versions:

```powershell
python --version
node --version
npm --version
git --version
docker --version
docker compose version
```

If you use the `py` launcher on Windows, check Python 3.11 with:

```powershell
py -3.11 --version
```

---

# 4. Installation and Setup — Windows

There are two ways to run EmailGuardian AI:

1. **Local development:** Run the backend and frontend separately.
2. **Docker Compose:** Run the application services in containers.

Choose one method to start. Docker Compose is recommended if you want the complete application stack, including PostgreSQL, Redis, and the Celery worker.

## Method A: Run Locally

### Step 1. Download the Project

Clone the GitHub repository:

```powershell
git clone YOUR_GITHUB_REPOSITORY_URL
```

Or download the ZIP from GitHub and extract it.

Open PowerShell and navigate to the project directory:

```powershell
cd EmailGuardian-AI
```

Make sure you are in the directory containing `requirements.txt`, `docker-compose.yml`, and `frontend`.

### Step 2. Create a Python Virtual Environment

Create the virtual environment:

```powershell
py -3.11 -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\Activate.ps1
```

If PowerShell blocks script execution, run this command in the current terminal:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

Then activate the environment again:

```powershell
.venv\Scripts\Activate.ps1
```

Upgrade pip:

```powershell
python -m pip install --upgrade pip
```

### Step 3. Install Backend Dependencies

Install the project dependencies:

```powershell
pip install -r requirements.txt
```

Verify the installation:

```powershell
python -m pip check
```

### Step 4. Configure Environment Variables

Create your local environment file:

```powershell
Copy-Item .env.example .env
```

Open `.env`:

```powershell
notepad .env
```

Configure the required values.

At minimum, use your own strong values for:

```env
AUTH_SECRET=YOUR_LONG_RANDOM_SECRET
ADMIN_EMAIL=admin@example.com
ADMIN_PASSWORD=YOUR_STRONG_ADMIN_PASSWORD
```

For local development, the database can use SQLite if your configuration supports it:

```env
DATABASE_URL=sqlite:///./data/emailguardian.db
```

Use the values and variable names defined in the supplied `.env.example` as the source of truth. Do not replace unrelated settings or remove required configuration.

Generate a secure random secret with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Copy the generated value into `AUTH_SECRET`.

Use a separate strong password for the administrator account.

**Security reminder:** Never upload `.env` or real API keys, database passwords, authentication secrets, or administrator credentials to GitHub.

### Step 5. Start the Backend API

From the project root, with the virtual environment activated:

```powershell
uvicorn emailguardian.api:app --reload
```

The backend should start at:

```text
http://localhost:8000
```

Open these endpoints in your browser:

| URL | Purpose |
|---|---|
| http://localhost:8000/docs | Interactive API documentation |
| http://localhost:8000/health | Application health |
| http://localhost:8000/ready | Database and Redis readiness |
| http://localhost:8000/models | Model and provider availability |

Keep this terminal running.

> The `/ready` endpoint requires the configured database and Redis services to be available. If you are using SQLite without Redis, readiness may not succeed. Follow the Docker Compose instructions or configure Redis separately when using features that require it.

### Step 6. Install Frontend Dependencies

Open a second PowerShell terminal.

Navigate to the frontend directory:

```powershell
cd frontend
```

Install the dependencies using the committed lockfile:

```powershell
npm ci
```

Create the frontend environment file if it does not already exist:

```powershell
Copy-Item .env.example .env
```

Configure the API URL according to the variable documented in `frontend/.env.example`. For a local backend, the API address is:

```text
http://localhost:8000
```

Start the frontend:

```powershell
npm run dev
```

Open:

**http://localhost:5173**

Your frontend should now connect to the backend.

---

# 5. Run the Complete Application Using Docker

Docker Compose is the recommended method for running the complete application stack.

It starts the following services:

- React frontend
- FastAPI backend
- PostgreSQL database
- Redis
- Celery background worker

### Step 1. Install and Start Docker Desktop

Install Docker Desktop and make sure its engine is running.

Verify:

```powershell
docker info
```

Check Docker Compose:

```powershell
docker compose version
```

### Step 2. Configure the Environment

Return to the project root:

```powershell
cd EmailGuardian-AI
```

Create the environment file:

```powershell
Copy-Item .env.example .env
```

Open it:

```powershell
notepad .env
```

Configure the required values, including:

- `AUTH_SECRET`
- `POSTGRES_PASSWORD`
- `ADMIN_EMAIL`
- `ADMIN_PASSWORD`
- `CORS_ORIGINS`
- `VITE_API_URL`

Use strong, unique secrets. Do not share them or commit `.env`.

For local Docker development, configure the frontend API URL and CORS origins according to the Docker Compose configuration and the environment-variable documentation.

### Step 3. Validate Environment Configuration

Run:

```powershell
python scripts/validate_env.py
```

Resolve any reported configuration errors before continuing.

For production-oriented configuration checks, use the production validation mode only after configuring the required production settings:

```powershell
python scripts/validate_env.py --production
```

### Step 4. Build and Start the Containers

Run:

```powershell
docker compose up --build
```

The first build may take several minutes because Docker needs to download base images and install dependencies.

Keep this terminal open.

To run the services in the background instead:

```powershell
docker compose up --build -d
```

### Step 5. Verify Running Services

Run:

```powershell
docker compose ps
```

Check the application logs:

```powershell
docker compose logs --tail=100
```

Check API health:

```powershell
Invoke-WebRequest http://localhost:8000/health
```

Check API readiness:

```powershell
Invoke-WebRequest http://localhost:8000/ready
```

Check whether the Celery worker responds:

```powershell
docker compose exec worker celery -A emailguardian.workers.celery_app.app inspect ping
```

A successful worker check should return a response from the worker.

### Step 6. Open EmailGuardian AI

| Component | Address |
|---|---|
| Frontend | http://localhost:5173 |
| Backend API | http://localhost:8000 |
| API Documentation | http://localhost:8000/docs |
| Health Check | http://localhost:8000/health |
| Readiness Check | http://localhost:8000/ready |

### Step 7. Stop the Application

To stop the running services:

```powershell
docker compose down
```

This stops and removes the containers but preserves named database volumes.

**Important:** Do not use `docker compose down -v` unless you deliberately intend to delete the database volumes and their stored data.

To start the application again:

```powershell
docker compose up -d
```

To follow logs:

```powershell
docker compose logs -f
```

---

# 6. Machine Learning — Train an Email Classification Model

EmailGuardian AI includes an email-specific machine-learning training pipeline.

However, the original dataset included in the project contains 5,572 SMS-derived records with `Category` and `Message` columns.

It is not a suitable email dataset and is not used as the default email-classification model.

**You must prepare a suitable email dataset and train an email model before claiming that ML-based email classification is available.**

## Step 1. Prepare an Email Dataset

The training pipeline supports structured email data.

An example CSV:

```csv
label,subject,body,sender,reply_to,campaign_id,timestamp
phishing,Account Alert,Verify your account now,security@example.com,,campaign-001,2025-02-01T10:00:00Z
legitimate,Meeting Notes,Here are the meeting notes,person@example.com,,campaign-002,2025-02-02T10:00:00Z
```

Supported label values include:

- `phishing`
- `spam`
- `bec`
- `malicious`
- `legitimate`
- `ham`
- `benign`
- `safe`

For numeric labels, the pipeline interprets:

- `1` = malicious
- `0` = legitimate

Verify the label convention of every source before training.

The model target convention is:

- `0` = malicious
- `1` = legitimate

The training pipeline also supports email corpora organized into class directories:

```text
data/
└── raw/
    └── my_corpus/
        ├── legitimate/
        │   ├── email1.eml
        │   └── email2.eml
        │
        ├── phishing/
        │   ├── email1.eml
        │   └── email2.eml
        │
        ├── spam/
        └── bec/
```

## Step 2. Review Dataset Sources

Before downloading or using a dataset:

1. Open `data/datasets/SOURCES.md`.
2. Review the dataset's license and usage restrictions.
3. Check privacy and redistribution requirements.
4. Preserve dataset provenance and source information.
5. Keep raw datasets out of GitHub.

The `.gitignore` file excludes `data/raw/`.

## Step 3. Download a Curated Dataset

After reviewing the rights and terms, the Zenodo download script can be used:

```powershell
python scripts/download_zenodo_dataset.py --record-id 8339691 --file CEAS_08.csv --file Enron.csv --file SpamAssasin.csv --confirm-rights-reviewed
```

The script verifies downloaded files against Zenodo metadata.

It does not determine whether your intended use is legally permitted.

## Step 4. Convert MBOX Files (If Required)

For an MBOX email corpus:

```powershell
python scripts/mbox_to_csv.py data/raw/phishing.mbox --label phishing --output data/raw/phishing.csv
```

Do not open links or execute attachments from untrusted emails.

## Step 5. Merge Email Datasets

Example:

```powershell
python scripts/merge_email_csvs.py --input data/raw/zenodo/8339691/CEAS_08.csv --input data/raw/zenodo/8339691/Enron.csv --input data/raw/zenodo/8339691/SpamAssasin.csv --output data/raw/email_corpus.csv
```

Review the merged dataset before training.

Pay particular attention to:

- Label consistency
- Duplicate emails
- Campaign overlap
- Missing values
- Dataset provenance
- Date and timestamp formats

## Step 6. Train Machine-Learning Models

Run a quick training experiment:

```powershell
python -m emailguardian.train_email_models --data data/raw/email_corpus.csv --quick
```

For the full training search:

```powershell
python -m emailguardian.train_email_models --data data/raw/email_corpus.csv
```

The training pipeline supports models including:

- Logistic Regression
- Linear SVC
- Multinomial Naive Bayes
- Decision Tree
- Random Forest
- Extra Trees
- KNN
- XGBoost and LightGBM when their optional dependencies are installed

The pipeline includes text features, sender-domain features, security indicators, duplicate handling, evaluation, and model-artifact generation.

Generated model artifacts and metrics are stored in:

```text
artifacts/email_ml/
```

## Step 7. Verify Model Availability

Restart the API after training.

Open:

```text
http://localhost:8000/models
```

Check the model comparison endpoint:

```text
http://localhost:8000/models/compare
```

Verify that the trained model is actually detected before claiming that email ML classification is operational.

---

# 7. Deep Learning — Optional

The project includes training pipelines for:

- LSTM
- BiLSTM
- DistilBERT

Deep-learning training requires a suitable email dataset and additional dependencies.

### Step 1. Install Deep-Learning Dependencies

Activate the Python virtual environment and run:

```powershell
pip install -r requirements-dl.txt
```

### Step 2. Train LSTM

```powershell
python -m emailguardian.dl.train_text_models --data data/raw/email_corpus.csv --model lstm --epochs 8
```

### Step 3. Train BiLSTM

```powershell
python -m emailguardian.dl.train_text_models --data data/raw/email_corpus.csv --model bilstm --epochs 8
```

### Step 4. Train DistilBERT

```powershell
python -m emailguardian.dl.train_distilbert --data data/raw/email_corpus.csv --epochs 2
```

Deep-learning training may require substantial memory, processing time, and model downloads. CPU training can be slow.

Saved artifacts are stored in:

```text
artifacts/dl/
```

Restart the API after training and verify the available models.

To generate a model comparison report:

```powershell
python scripts/compare_models.py
```

---

# 8. Optional Dependencies

Additional capabilities can be installed separately.

| Requirements file | Purpose |
|---|---|
| `requirements-dl.txt` | Deep-learning dependencies |
| `requirements-xai.txt` | SHAP and LIME |
| `requirements-security.txt` | Additional email authentication and domain-alignment helpers |
| `requirements-optional.txt` | Optional QR-code decoding |
| `requirements-ml-extra.txt` | XGBoost and LightGBM |

Install only what you need:

```powershell
pip install -r requirements-xai.txt
```

```powershell
pip install -r requirements-security.txt
```

```powershell
pip install -r requirements-optional.txt
```

```powershell
pip install -r requirements-ml-extra.txt
```

Some security checks require trusted receiving-mail-server metadata. User-supplied email headers alone should not be treated as verified SPF, DKIM, or DMARC evidence.

---

# 9. Optional External Integrations

EmailGuardian AI supports optional integrations with external security and AI providers.

Configure the required API keys in your local `.env` file.

| Environment variable | Purpose |
|---|---|
| `VIRUSTOTAL_API_KEY` | VirusTotal reputation checks |
| `URLHAUS_AUTH_KEY` | URLhaus integration |
| `GOOGLE_WEBRISK_API_KEY` | Google Web Risk |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing |
| `URLSCAN_API_KEY` | urlscan integration |
| `LLM_API_KEY` | Optional LLM explanation service |
| `LLM_BASE_URL` | LLM provider endpoint |
| `LLM_MODEL` | Selected LLM model |

These integrations are optional and require valid provider credentials.

Important privacy considerations:

- External reputation lookups may transmit submitted URLs to third-party providers.
- urlscan submissions require explicit confirmation and default to private visibility in the integration.
- Private visibility does not mean that the URL stays on your computer; it is still transmitted to urlscan.
- LLM explanations are subject to the configured provider's data-handling policies.
- Review each provider's current terms, pricing, rate limits, and privacy policies before enabling it.

Do not assume that an integration is operational merely because its API key is configured.

---

# 10. Important API Endpoints

The backend exposes the following API endpoints.

| Endpoint | Purpose |
|---|---|
| `GET /health` | Application liveness and model status |
| `GET /ready` | Database and Redis readiness |
| `GET /models` | ML, DL, LLM, and provider availability |
| `GET /models/compare` | Model comparison information |
| `POST /auth/register` | User registration |
| `POST /auth/login` | User authentication |
| `POST /emails/analyze` | Single-email investigation |
| `POST /emails/upload` | Upload and analyze `.eml` or `.txt` files |
| `POST /emails/batch` | Queue multiple email records |
| `POST /emails/batch/upload` | Queue MBOX or CSV processing |
| `GET /jobs/{job_id}` | Check batch-job status |
| `POST /urls/analyze` | Structural URL analysis |
| `POST /urls/reputation` | External URL reputation checks |
| `POST /urls/sandbox-submit` | Explicit urlscan submission |
| `GET /urls/sandbox-result/{scan_id}` | Retrieve urlscan results |
| `POST /domains/policy` | DNS SPF and DMARC policy checks |
| `POST /emails/authentication` | Trusted-MTA email authentication verification |
| `POST /emails/analyze-verified` | Investigation using trusted authentication evidence |
| `POST /behavior/analyze` | Sender-behavior anomaly scoring |
| `POST /attachments/analyze` | Static attachment analysis |
| `POST /attachments/qr` | Optional QR-code extraction |
| `POST /ai/explain` | Evidence-grounded LLM explanation |
| `POST /feedback` | Submit investigation feedback |
| `GET /feedback` | Retrieve user feedback history |
| `GET /history` | Retrieve user scan history |
| `DELETE /history/{scan_id}` | Delete a user's scan |
| `DELETE /account` | Delete the user's account and stored records |
| `GET /reports/{scan_id}` | Download a JSON or CSV report |
| `POST /campaigns/cluster` | Similarity-based campaign grouping |
| `/admin/*` | Administrative and model-management endpoints |

Authentication requirements vary by endpoint.

For the complete request schemas, authentication requirements, and response formats, open:

**http://localhost:8000/docs**

---

# 11. Testing and Code Quality

Run these commands from the project root with the virtual environment activated.

### Python Compilation Check

```powershell
python -m compileall -q emailguardian tests scripts
```

### Dependency Check

```powershell
python -m pip check
```

### Automated Backend Tests

```powershell
python -m pytest -v
```

### Frontend Dependency Installation

```powershell
cd frontend
npm ci
```

### Frontend Production Build

```powershell
npm run build
```

### Frontend Security Audit

```powershell
npm audit
```

Run the checks after modifying the project and before creating a release.

---

# 12. Research and Model Evaluation

For meaningful research results, compare the following approaches:

1. TF-IDF machine-learning baseline.
2. LSTM.
3. BiLSTM.
4. DistilBERT.
5. ML with URL, sender, header, and content indicators.
6. Full GuardianRisk-X evidence fusion.

Evaluate models using:

- Precision
- Recall
- F1-score
- PR-AUC
- ROC-AUC
- False-positive rate
- Brier score and calibration
- Prediction latency
- Model size

Use campaign-aware or chronological holdout datasets wherever metadata permits.

Keep real and synthetic data separate during evaluation. Do not present synthetic smoke-test results as real-world model performance.

### GuardianRisk-X

GuardianRisk-X combines security evidence into an explainable risk score.

It is an evidence-fusion and risk-assessment mechanism, not automatically a calibrated probability of maliciousness.

A high risk score should be interpreted as a stronger collection of suspicious indicators, not as a guaranteed prediction.

---

# 13. Security and Privacy

EmailGuardian AI processes potentially sensitive email content. Use appropriate safeguards.

- Never commit `.env` files or API credentials.
- Do not upload private email datasets to public repositories.
- Restrict database and Redis access.
- Use HTTPS and secure secret management in production.
- Configure authentication and authorization correctly.
- Review external-provider data-sharing policies.
- Keep uploaded email attachments isolated and do not execute them.
- Apply appropriate data-retention and deletion policies.
- Use trusted mail-server evidence for email authentication verification.
- Back up persistent database data.
- Review `docs/SECURITY_MODEL.md` before deployment.

Batch processing can temporarily place email content in Redis. Protect Redis with private networking, suitable access controls, and appropriate retention settings before processing real private emails.

---

# 14. Documentation

Additional project documentation is available in the `docs/` directory.

| Document | Description |
|---|---|
| `docs/ARCHITECTURE.md` | System architecture |
| `docs/API_REFERENCE.md` | API documentation |
| `docs/RESEARCH_PROTOCOL.md` | Research and evaluation methodology |
| `docs/TESTING.md` | Testing instructions |
| `docs/DEPLOYMENT_GUIDE.md` | Deployment guidance |
| `docs/SECURITY_MODEL.md` | Security considerations |
| `docs/IMPLEMENTATION_STATUS.md` | Implementation status |

Dataset source information:

```text
data/datasets/SOURCES.md
```

---

# 15. Current Implementation Status and Limitations

EmailGuardian AI includes the application architecture and training pipelines, but not every optional capability is ready for production use.

| Component | Status |
|---|---|
| React frontend | Implemented |
| FastAPI backend | Implemented |
| GuardianRisk-X | Implemented as an evidence-fusion risk-scoring mechanism |
| Database integration | Implemented |
| Redis integration | Implemented |
| Celery batch worker | Implemented |
| ML training pipeline | Implemented; requires a suitable email dataset and training |
| Email-trained ML model | Not included by default |
| Deep-learning training pipelines | Available; require dependencies, data, and training |
| Trained DL models | Not included by default |
| External threat-intelligence providers | Optional; require configuration and credentials |
| LLM explanations | Optional; require provider configuration |
| Cloud deployment | Not included by default |

The application should not be described as having production-ready email classification until suitable models have been trained, evaluated, integrated, and verified.

---

# 16. Future Scope

Potential future improvements include:

- Training and evaluating stronger email-specific ML and DL models.
- Fine-tuning transformer-based email classifiers.
- Improving phishing and business-email-compromise detection.
- Adding real-time email gateway integrations.
- Improving threat-intelligence correlation.
- Expanding explainability and model monitoring.
- Adding more comprehensive security testing.
- Supporting scalable cloud deployment.
- Improving multilingual phishing detection.

---

# 17. Contributing

Contributions and suggestions are welcome.

1. Fork the repository.
2. Create a new feature branch.
3. Make your changes.
4. Run the relevant automated tests.
5. Submit a pull request describing your changes.

Please do not include private datasets, generated secrets, credentials, or large trained-model artifacts in pull requests.

---

# 18. License

Check the repository's `LICENSE` file for the applicable project license.

Dataset licenses and third-party dependency licenses remain separate and must be reviewed independently.

---

## EmailGuardian AI

**Beyond Spam Detection — Intelligent Email Threat Investigation**

Built to make email-security investigation more explainable, extensible, and accessible.