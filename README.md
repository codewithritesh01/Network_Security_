# 🛡️ NetGuard AI: Advanced Phishing Detection & Network Security

NetGuard AI is a production-ready, hybrid cybersecurity system designed to identify and classify phishing websites in milliseconds. By combining a **30-feature Machine Learning classifier** with a **real-time Heuristic Threat Engine**, NetGuard AI delivers exceptional detection accuracy, transparent risk factor explanations, and high-performance scanning via a beautiful modern web application.

🚀 **[Live Web App Demo](https://network-security-1n52.onrender.com)**

![NetGuard AI Dashboard](assets/Screenshot%202026-05-19%20113710.png)

---

## 🌟 Key Capabilities

### 1. Hybrid Detection Engine
*   **Machine Learning Classifier (AI-Driven):** Uses an optimized Scikit-Learn pipeline to parse input URLs into **30 critical security features** (e.g., URL length, shortener usage, subdomains, SSL presence, IP usage, abnormal formatting).
*   **Heuristic Risk Analysis Engine (Rule-Driven):** Performs deep active assessments:
    *   **DNS & DNS-Record Checks:** Resolves domains dynamically to verify host activity.
    *   **WHOIS Age & Registration Audits:** Warns about newly registered domains (e.g., registered under 30 days ago).
    *   **Entropy & Randomness Audits:** Detects generated gibberish and high-randomness domain patterns (often used in automated command & control campaigns).
    *   **Blacklisted Top-Level Domains (TLDs) & Keyword Scans:** Matches suspicious structures and phishing keywords (e.g., `login`, `wp-admin`, `secure`, `.xyz`, `.tk`).
    *   **VirusTotal Threat Intelligence Integration:** Pulls direct scan statistics from third-party vendor engines.
*   **Unified Safety Score:** Intelligently balances and merges ML model probabilities with heuristic penalty points to generate a safe, medium-risk, or high-risk classification with clear context.

### 2. Industry-Standard MLOps Pipeline
Built to follow enterprise patterns, the training pipeline inside `Network_Security` contains:
*   **Data Ingestion:** Imports raw dataset structures (CSV) and manages automated transfers directly to a MongoDB database instance.
*   **Data Validation:** Checks ingested dataset schemas against baseline schema definitions (`schema.yaml`) and tracks data drift.
*   **Data Transformation:** Normalizes numerical attributes and applies KNN Imputation (`n_neighbors=3`) to handle missing features.
*   **Model Training:** Trains multiple classification algorithms, checks for overfitting/underfitting, and tracks runs with **MLflow**.
*   **Serialized Artifact Management:** Saves production-ready preprocessor pipelines and model outputs inside `Final_model/` for direct server serving.

### 3. Sleek Security Dashboard
*   FastAPI backend supporting async web queries.
*   Elegant responsive frontend featuring modern typography (`Outfit` & `Space Grotesk`), vibrant risk-based visual indicators, and micro-animated circular progress gauges showing real-time AI confidence values.

---

## 📁 Repository Structure

```text
├── .env                         # Local environment configuration
├── Dockerfile                   # Multi-stage Docker build recipe
├── render.yaml                  # Infrastructure-as-code recipe for Render cloud hosting
├── Push_data.py                 # Ingests and migrates training data to MongoDB
├── app.py                       # FastAPI Application backend & APIs
├── main.py                      # Core Machine Learning training pipeline controller
├── setup.py                     # Project packaging and setuptools installation
├── requirements.txt             # Python dependency requirements
├── Final_model/                 # Live serialized model artifacts
│   ├── model.pkl                # Trained classification model
│   └── preprocessor.pkl         # Serialized feature preprocessing pipeline
├── data_schema/                 # System and model schemas
│   └── schema.yaml              # Schema structure and type mappings
├── templates/                   # Frontend user interfaces
│   ├── index.html               # Main dashboard UI page
│   └── result.html              # Custom result view component
├── static/                      # Static assets (images, css, favicons)
└── Network_Security/            # Internal core module
    ├── constant/                # Global system constants & parameters
    ├── logging/                 # Logging utils
    ├── exception/               # Custom system exception handlings
    ├── components/              # MLOps components (ingestion, validation, transformation, training)
    └── utils/                   # ML utils, feature extraction, and Heuristic Risk Engine
```

---

## ⚙️ Technology Stack

*   **Backend Framework:** FastAPI, Uvicorn
*   **Machine Learning:** Scikit-Learn, Pandas, NumPy, MLflow
*   **Databases:** MongoDB (PyMongo)
*   **Threat APIs & System Utilities:** Python-whois, Socket DNS resolver, Requests, Certifi
*   **Frontend Design:** Bootstrap 5, Vanilla CSS (Glassmorphism & HSL variables), Vanilla JS

---

## 📈 System Architecture

```mermaid
flowchart TD
    A[User Inputs URL] --> B[FastAPI Web Handler]
    B --> C[Feature Extraction Engine]
    B --> D[Heuristic Threat Engine]
    
    C -->|Extracts 30 Features| E[ML Preprocessor & Model]
    E -->|Calculates Prediction & Probability| F[Unified Risk Fusion Engine]
    
    D -->|Active WHOIS & DNS Scan| G[Heuristic Threat Scores]
    D -->|Keyword & TLD Threat Checks| G
    D -->|VirusTotal API Intelligence| G
    G -->|Extracts Threat Points| F
    
    F -->|Computes Assessment Score| H[Dynamic Security Result Dashboard]
```

---

## 📊 Sample Detection Results & Analysis

When a scan is initiated, the system analyzes the target website in real-time. Below is an example of a **High-Risk Phishing** threat detection result:

![NetGuard AI Phishing Analysis Result](assets/Screenshot%202026-05-19%20113710.png)

### Key Metrics & Indicators:
*   **Target URL:** `https://amazon-login-security.in` (mimicking Amazon's official login & safety pages).
*   **Assessment Status:** **High Risk Phishing** with a red critical classification badge.
*   **Active Risk Factors Detected:**
    *   **DNS Resolution Failure:** Domain is not active or could not be reached.
    *   **Registry Missing:** Could not retrieve WHOIS registry metadata (indicates a spoofed or unregistered host).
    *   **Gibberish & Entropy:** Detected high domain name entropy (suggests automated generation).
    *   **Deceptive Keywords:** High-risk brand keywords (`login`, `security`) contained in the URL structure.
*   **Security Barrier:** Prompts the user with a highly noticeable and actionable **"Acknowledge Risk"** modal, explaining critical threats transparently before any network exposure.

---

## 🚀 Installation & Local Setup

### 1. Prerequisites
*   Python 3.10+
*   MongoDB Atlas cluster or running Local MongoDB server

### 2. Clone and Setup Environment
```bash
# Clone the repository
git clone https://github.com/codewithritesh01/Network_Security_.git
cd "Network Security Project"

# Create a virtual environment
python -m venv venv

# Activate the environment
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies and project as a package
pip install -r requirements.txt
pip install -e .
```

### 3. Configure Environment Variables
Create a `.env` file in the root directory:
```env
MONGODB_URL_KEY="your_mongodb_connection_string"
MONGO_DB_URL="your_mongodb_connection_string"
VIRUSTOTAL_API_KEY="your_optional_virustotal_api_key"
PORT=8000
```

---

## 🏋️ Running the ML Pipeline

### 1. Ingest Data into MongoDB
To push the training data CSV to your database collection:
```bash
python Push_data.py
```

### 2. Execute Training Pipeline
To run the full end-to-end MLOps pipeline (Ingestion ➔ Validation ➔ Transformation ➔ Training):
```bash
python main.py
```
*You can track the trained models and parameter logs using **MLflow** by launching the UI:*
```bash
mlflow ui
```

---

## 💻 Running the Web Application

To spin up the web dashboard locally:
```bash
python app.py
```
The server will start on **`http://localhost:8000`** with live reloading enabled.

---

## 🐳 Docker Containerization

To package and run the application inside a container:
```bash
# Build the Docker image
docker build -t netguard-ai .

# Run the Docker container
docker run -p 8000:8000 --env-file .env netguard-ai
```

---

## ☁️ Deployment

This project is pre-configured for automated Git-triggered deployments on **Render** (or any other container deployment engine) using `render.yaml`. 

🚀 **Live Deployment URL:** [https://network-security-1n52.onrender.com](https://network-security-1n52.onrender.com)

To host the app on Render:
1. Connect your repository to Render.
2. Select the **Web Service** option.
3. Configure the environment variables (`MONGODB_URL_KEY`, `PORT`) in the Render Dashboard.
4. Render will automatically parse the `Dockerfile` and deploy the service.

---

## 🤝 Contributor Credits

*   **Author:** Ritesh Choudhari
*   **Email:** [riteshchoudhari003@gmail.com](mailto:riteshchoudhari026@gmail.com)
*   **Project Link:** [GitHub Repository](https://github.com/codewithritesh01/Network_Security_)