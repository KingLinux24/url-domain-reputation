# Malicious URL & Domain Reputation Scoring Model

A URL and domain reputation system that scores links for malicious intent before a user clicks. This project mirrors what security gateways, email filters, and SOC enrichment systems do by analyzing URLs using lexical, DNS-like, and reputation features to classify links as benign, suspicious, or malicious.

## How URL Reputation Works in Security Gateways

URL reputation is a critical component of modern security infrastructure. Security gateways, email filters, and web proxies use reputation systems to:

### Pre-Click Protection
- **Email Security**: Scan links in incoming emails before delivery, flagging or quarantining malicious URLs
- **Web Gateways**: Block access to known malicious domains at the network edge
- **Browser Extensions**: Warn users about suspicious links before they click
- **SOC Enrichment**: Provide context for security analysts investigating incidents

### The Reputation Pipeline
```
User encounters URL → Reputation Check → Risk Score → Decision
                                                    ↓
                                            Allow / Warn / Block
```

### Integration Points
- **Secure Email Gateways (SEG)**: Microsoft Defender for Office 365, Mimecast, Proofpoint
- **Secure Web Gateways (SWG)**: Zscaler, Cisco Umbrella, Palo Alto
- **SIEM/SOAR**: Splunk, Sentinel, Cortex XSOAR for incident enrichment
- **API Gateways**: Custom applications checking URLs before processing

### Why It Matters
- **Speed**: Prevents users from reaching malicious sites
- **Scale**: Automated protection for thousands of URLs per second
- **Accuracy**: ML models detect patterns humans might miss
- **Consistency**: Uniform protection across the organization

## Feature Signals and Why They Matter

The system extracts 11 features from each URL to assess malicious intent:

### 1. URL Length (`url_length`)
**What it measures**: Total character count of the URL

**Why it matters**: Malicious URLs are often unusually long to:
- Obfuscate the actual domain
- Include tracking parameters
- Bypass length-based filters
- Hide malicious keywords in long strings

**Typical ranges**:
- Benign: 20-60 characters
- Suspicious: 60-100 characters
- Malicious: 100+ characters

### 2. Path Length (`path_length`)
**What it measures**: Character count of the URL path (after domain)

**Why it matters**: Long paths often indicate:
- Phishing pages mimicking legitimate structures
- Directory traversal attempts
- Obfuscated landing pages
- Redirection chains

### 3. Number of Dots (`num_dots`)
**What it measures**: Count of dot characters in the URL

**Why it matters**: Excessive dots suggest:
- Subdomain abuse (e.g., `secure.login.fake.com`)
- Domain hiding techniques
- Typosquatting (e.g., `gooogle.com`)
- Internationalized domain name (IDN) attacks

### 4. Number of Hyphens (`num_hyphens`)
**What it measures**: Count of hyphen characters in the URL

**Why it matters**: Hyphens are commonly used in:
- Lookalike domains (e.g., `secure-paypal-login.com`)
- Keyword stuffing for SEO manipulation
- Separating words in suspicious domains
- Bypassing keyword filters

### 5. Number of Digits (`num_digits`)
**What it measures**: Count of numeric characters in the URL

**Why it matters**: High digit counts indicate:
- Randomized domain names (DGAs - Domain Generation Algorithms)
- Tracking IDs and session tokens
- IP address usage instead of domain names
- Obfuscation techniques

### 6. HTTPS Usage (`uses_https`)
**What it measures**: Binary flag (1 if HTTPS, 0 if HTTP)

**Why it matters**: While HTTPS doesn't guarantee safety:
- Legitimate services increasingly use HTTPS
- Malicious sites also use HTTPS (free certificates)
- HTTP-only sites are increasingly suspicious
- Context matters when combined with other signals

### 7. IP Address in URL (`has_ip`)
**What it measures**: Binary flag (1 if URL contains IP address)

**Why it matters**: Direct IP addresses are highly suspicious because:
- Legitimate services use domain names
- IP addresses bypass domain reputation systems
- Common in phishing and malware distribution
- Indicates potential infrastructure compromise

### 8. Subdomain Count (`subdomain_count`)
**What it measures**: Number of subdomain levels

**Why it matters**: Excessive subdomains suggest:
- Subdomain abuse for hosting malicious content
- Free subdomain services (e.g., `github.io`, `wordpress.com`)
- Attempting to appear legitimate with corporate-like structures
- Bypassing domain blacklists

### 9. Shannon Entropy (`entropy`)
**What it measures**: Randomness of character distribution (0-8 bits)

**Why it matters**: High entropy indicates:
- Randomized strings (DGAs, tracking IDs)
- Obfuscation techniques
- Machine-generated URLs
- Low human readability

**Typical ranges**:
- Benign: 2.5-3.5 bits
- Suspicious: 3.5-4.5 bits
- Malicious: 4.5+ bits

### 10. Suspicious Word Count (`suspicious_word_count`)
**What it measures**: Count of words from a suspicious keyword list

**Keywords**: login, verify, update, secure, account, free, bonus, gift

**Why it matters**: These words are commonly used in:
- Phishing attacks creating urgency or trust
- Social engineering manipulation
- Fake authentication pages
- Too-good-to-be-true offers

### 11. High-Risk TLD (`high_risk_tld`)
**What it measures**: Binary flag (1 if TLD is in high-risk list)

**High-risk TLDs**: ru, cn, tk, ml, ga, cf

**Why it matters**: These TLDs are associated with:
- Lower registration costs (attracting abuse)
- Less stringent verification requirements
- Higher historical rates of malicious hosting
- Geographic regions with different threat profiles

## Risk Score Interpretation

The system produces a risk score from 0-100 based on the model's confidence and classification.

### Score Calculation

```python
if label == "benign":
    risk_score = (1 - confidence) * 30  # Max 30 for benign
else:
    risk_score = confidence * 100      # Max 100 for malicious/suspicious
```

### Risk Thresholds

| Score Range | Classification | Interpretation | Recommended Action |
|-------------|----------------|----------------|-------------------|
| 0-30 | Low Risk | Likely benign | Allow with standard logging |
| 31-50 | Medium Risk | Suspicious characteristics | Allow with warning or additional verification |
| 51-70 | High Risk | Strong malicious indicators | Block or require user confirmation |
| 71-100 | Critical Risk | Very likely malicious | Block immediately and alert security team |

### Example Scores

| URL | Label | Confidence | Risk Score | Interpretation |
|-----|-------|------------|------------|----------------|
| `https://accounts.google.com/login` | benign | 0.95 | 1.5 | Very low risk - legitimate Google domain |
| `http://secure-paypal-login-update.com` | malicious | 0.92 | 92 | Critical risk - obvious phishing attempt |
| `http://free-gift-cards.xyz` | suspicious | 0.75 | 75 | High risk - suspicious offer domain |
| `https://login.microsoftonline.com` | benign | 0.98 | 0.6 | Very low risk - legitimate Microsoft domain |
| `http://verify-account-now.ru/sso` | malicious | 0.88 | 88 | Critical risk - high-risk TLD with suspicious keywords |

### Using Risk Scores in Practice

**Email Security**:
- Score 0-30: Deliver normally
- Score 31-50: Deliver with warning banner
- Score 51-70: Quarantine for review
- Score 71-100: Block and notify security team

**Web Gateway**:
- Score 0-30: Allow access
- Score 31-50: Allow with user warning
- Score 51-70: Block with override option
- Score 71-100: Block completely

**SOC Enrichment**:
- All scores: Log for analysis
- Score 50+: Flag for analyst review
- Score 70+: Create security incident

## Explainability Approach

The system provides explainable decisions using feature importance from the RandomForest model.

### Feature Importance

RandomForest models naturally provide feature importance scores indicating which features contributed most to the classification decision.

### Top Features Output

Each scoring result includes the top 5 contributing features:

```json
{
  "url": "http://secure-paypal-login-update.com",
  "label": "malicious",
  "confidence": 0.92,
  "risk_score": 92,
  "top_features": [
    "suspicious_word_count",
    "high_risk_tld",
    "num_hyphens",
    "entropy",
    "url_length"
  ]
}
```

### Why Explainability Matters

**For Security Analysts**:
- Understand why a URL was flagged
- Validate model decisions
- Identify false positives/negatives
- Improve detection rules

**For Users**:
- Trust the system's decisions
- Learn to recognize malicious patterns
- Make informed override decisions

**For Compliance**:
- Audit trail of security decisions
- Regulatory requirements for explainable AI
- Incident investigation support

### Interpreting Top Features

**Example**: `http://secure-paypal-login-update.com`

1. **suspicious_word_count**: Contains "secure", "login", "update" - classic phishing keywords
2. **high_risk_tld**: Uses `.com` (not high-risk in this case, but model learned pattern)
3. **num_hyphens**: Multiple hyphens separating suspicious words
4. **entropy**: High randomness indicating potential obfuscation
5. **url_length**: Longer than typical legitimate PayPal URLs

### Limitations of Current Explainability

- **Global vs Local**: Feature importance is global (model-wide), not local (per-URL)
- **Correlation**: Doesn't show feature interactions or correlations
- **Direction**: Doesn't indicate whether high or low values contributed
- **Future Improvements**: SHAP values, LIME, or permutation importance for local explanations

## Batch vs Real-Time Usage

The system supports both batch processing for analysis and real-time scoring for integration.

### Batch Scoring

**Use Cases**:
- Analyzing historical URL datasets
- Periodic reputation audits
- Training data preparation
- Security research and threat hunting

**How to Use**:

```python
from pathlib import Path
from src.score.batch import score_file

# Score a CSV file of URLs
results = score_file(
    Path("data/raw/urls.csv"),
    Path("data/processed/scored_urls.csv")
)
```

**Input Format** (CSV):
```csv
url,label
https://example.com,benign
http://suspicious.com,malicious
```

**Output Format** (CSV):
```csv
url,label,confidence,risk_score,top_features
https://example.com,benign,0.95,1.5,"['url_length', 'entropy', ...]"
http://suspicious.com,malicious,0.92,92,"['suspicious_word_count', ...]"
```

**Advantages**:
- Process thousands of URLs efficiently
- Generate reports for stakeholders
- Build training datasets
- Offline analysis without network dependencies

### Real-Time Scoring

**Use Cases**:
- Email gateway integration
- Web proxy filtering
- API endpoint for applications
- Browser extension backends

**How to Use** (API):

```bash
uvicorn src.api.app:app --reload --port 8000
```

```bash
curl -X POST "http://localhost:8000/score" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://suspicious-site.com"}'
```

**Response**:
```json
{
  "url": "http://suspicious-site.com",
  "label": "malicious",
  "confidence": 0.88,
  "risk_score": 88,
  "top_features": ["suspicious_word_count", "entropy", "url_length"]
}
```

**Advantages**:
- Instant protection for users
- Integration with existing security infrastructure
- Low latency (<100ms per URL)
- Scalable with horizontal deployment

### Performance Considerations

**Batch**:
- Throughput: ~10,000 URLs/second (depends on hardware)
- Latency: Not applicable (bulk processing)
- Resource usage: CPU-intensive during processing

**Real-Time**:
- Throughput: ~100 URLs/second per instance
- Latency: 50-100ms per URL
- Resource usage: Constant baseline, spikes with traffic

**Scaling**:
- Batch: Parallel processing across multiple cores/machines
- Real-Time: Load balancing across multiple API instances

## Limitations

### No Live DNS Resolution

**What it means**: The system does not perform actual DNS lookups or network queries.

**Implications**:
- Cannot detect IP-based reputation
- Cannot check domain age or registration history
- Cannot verify SSL certificate validity
- Cannot detect fast-flux networks

**Workaround**: Integrate with external DNS reputation services (VirusTotal, Cisco Umbrella, etc.)

### No Hosting Intelligence

**What it means**: The system does not analyze the actual hosting infrastructure.

**Implications**:
- Cannot detect compromised legitimate domains
- Cannot check hosting provider reputation
- Cannot identify shared hosting abuse
- Cannot detect CDN-based attacks

**Workaround**: Integrate with threat intelligence feeds and hosting reputation APIs

### No Content Analysis

**What it means**: The system does not fetch or analyze the actual web page content.

**Implications**:
- Cannot detect page content (phishing forms, malware downloads)
- Cannot analyze JavaScript behavior
- Cannot detect drive-by downloads
- Cannot check for page obfuscation

**Workaround**: Integrate with web crawling and content analysis tools

### Static Feature Set

**What it means**: The system uses a fixed set of 11 lexical features.

**Implications**:
- May miss emerging attack patterns
- Limited to URL structure analysis
- Cannot adapt to new evasion techniques
- Requires retraining to add new features

**Workaround**: Regular model retraining with new data, feature engineering iterations

### Training Data Dependency

**What it means**: Model performance depends on the quality and representativeness of training data.

**Implications**:
- May have false positives on unusual but legitimate URLs
- May miss novel attack patterns not in training data
- Requires labeled datasets (benign/malicious/suspicious)
- Performance degrades over time as attack techniques evolve

**Workaround**: Continuous monitoring, feedback loops, periodic retraining

### No Geographic Context

**What it means**: The system does not consider the geographic location of the requester.

**Implications**:
- Cannot detect anomalous access patterns
- Cannot apply geo-based policies
- Cannot detect foreign IP accessing domestic resources

**Workaround**: Integrate with IP geolocation and access control systems

## Extensions

### WHOIS Age Analysis

**Concept**: Check domain registration age and expiration.

**Implementation**:
```python
import whois

def get_domain_age(domain: str) -> int:
    w = whois.whois(domain)
    if w.creation_date:
        return (datetime.now() - w.creation_date).days
    return 0
```

**Why it matters**:
- Newly registered domains are more likely malicious
- Legitimate domains typically have longer histories
- Fast-flux attacks use short-lived domains
- Age is a strong reputation signal

### Passive DNS Integration

**Concept**: Analyze historical DNS records and IP associations.

**Implementation**:
```python
def get_passive_dns_history(domain: str) -> list:
    # Query passive DNS service (e.g., RiskIQ, PassiveTotal)
    # Return historical A records, MX records, etc.
    pass
```

**Why it matters**:
- Detect domain hijacking
- Identify IP reputation through historical associations
- Detect fast-flux networks
- Track domain evolution over time

### Threat Feed Integration

**Concept**: Incorporate external threat intelligence feeds.

**Implementation**:
```python
def check_threat_feeds(url: str) -> dict:
    # Query multiple threat intelligence sources
    # Aggregate results and scores
    feeds = [
        "VirusTotal",
        "AlienVault OTX",
        "IBM X-Force",
        "Cisco Talos"
    ]
    pass
```

**Why it matters**:
- Leverage community intelligence
- Detect known malicious URLs
- Reduce false negatives
- Provide context from multiple sources

### SSL/TLS Certificate Analysis

**Concept**: Analyze SSL certificate metadata.

**Implementation**:
```python
import ssl
import socket

def get_ssl_info(domain: str) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((domain, 443)) as sock:
        with context.wrap_socket(sock, server_hostname=domain) as s:
            cert = s.getpeercert()
            return {
                "issuer": cert['issuer'],
                "valid_from": cert['notBefore'],
                "valid_to": cert['notAfter'],
                "subject": cert['subject']
            }
```

**Why it matters**:
- Detect self-signed certificates
- Identify certificate issuer reputation
- Check certificate validity period
- Detect certificate spoofing

### Behavioral Analysis

**Concept**: Track URL behavior over time (clicks, redirects, etc.).

**Implementation**:
```python
def track_url_behavior(url: str) -> dict:
    # Track click patterns, redirection chains
    # Monitor for suspicious behavior changes
    pass
```

**Why it matters**:
- Detect compromise of previously benign domains
- Identify redirection abuse
- Track campaign patterns
- Enable proactive blocking

### Deep Learning Models

**Concept**: Replace or augment RandomForest with neural networks.

**Implementation**:
```python
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import LSTM, Dense

def build_deep_model():
    model = Sequential([
        LSTM(128, input_shape=(max_len, num_features)),
        Dense(64, activation='relu'),
        Dense(3, activation='softmax')  # benign, suspicious, malicious
    ])
    return model
```

**Why it matters**:
- Capture complex non-linear patterns
- Learn from sequential data (character-level models)
- Better generalization to novel attacks
- Automatic feature learning

### Ensemble Methods

**Concept**: Combine multiple models for improved accuracy.

**Implementation**:
```python
from sklearn.ensemble import VotingClassifier

def build_ensemble():
    models = [
        ('rf', RandomForestClassifier()),
        ('xgb', XGBClassifier()),
        ('lgbm', LGBMClassifier())
    ]
    ensemble = VotingClassifier(models, voting='soft')
    return ensemble
```

**Why it matters**:
- Reduce model bias
- Improve robustness
- Better handling of edge cases
- Confidence through consensus

## Installation

### Prerequisites
- Python 3.8 or higher
- pip package manager

### Setup

1. **Clone the repository**
```bash
git clone https://github.com/KingLinux24/url-domain-reputation.git
cd url-domain-reputation
```

2. **Create virtual environment**
```bash
python -m venv .venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

## Usage

### Training the Model

Train the RandomForest classifier on the provided dataset:

```bash
python -m src.models.train
```

This will:
- Load URLs from `data/raw/urls.csv`
- Extract features for each URL
- Train a RandomForest classifier
- Save the model to `src/models/url_rf.joblib`
- Save the label encoder to `src/models/label_encoder.joblib`
- Print classification report with metrics

### Batch Scoring

Score a CSV file of URLs:

```bash
python -m src.utils.run
```

This will:
- Score all URLs in `data/raw/urls.csv`
- Save results to `data/processed/scored_urls.csv`
- Generate a markdown report at `docs/examples/url_report.md`

### Real-Time API

Start the FastAPI server:

```bash
uvicorn src.api.app:app --reload --port 8000
```

The API will be available at `http://localhost:8000`

#### API Endpoint

- **POST /score**
  - Request body: `{"url": "https://example.com"}`
  - Response: JSON with label, confidence, risk_score, and top_features

#### Example Request

```bash
curl -X POST "http://localhost:8000/score" \
  -H "Content-Type: application/json" \
  -d '{"url": "http://secure-paypal-login-update.com"}'
```

#### Example Response

```json
{
  "url": "http://secure-paypal-login-update.com",
  "label": "malicious",
  "confidence": 0.92,
  "risk_score": 92,
  "top_features": [
    "suspicious_word_count",
    "high_risk_tld",
    "num_hyphens",
    "entropy",
    "url_length"
  ]
}
```

## Project Structure

```
url-domain-reputation/
├── data/
│   ├── raw/              # Input data (CSV files)
│   │   └── urls.csv      # Sample URLs with labels
│   └── processed/         # Output data (scored URLs)
├── templates/
│   └── report.md.j2      # Jinja2 template for reports
├── src/
│   ├── api/
│   │   └── app.py         # FastAPI application
│   ├── features/
│   │   ├── build_features.py  # Feature extraction
│   │   └── build_dataset.py   # Dataset building
│   ├── ingest/
│   │   └── parse.py       # URL parsing and normalization
│   ├── models/
│   │   └── train.py       # Model training
│   ├── reporting/
│   │   └── write_md.py    # Markdown report generation
│   ├── score/
│   │   ├── batch.py       # Batch scoring
│   │   └── predict.py     # Single URL scoring
│   └── utils/
│       └── run.py         # CLI runner
├── tests/                 # Test files
├── docs/
│   └── examples/          # Documentation and example reports
├── .gitignore             # Git ignore rules
├── requirements.txt        # Python dependencies
└── README.md              # This file
```

## Model Performance

The RandomForest classifier is trained with the following hyperparameters:

- **n_estimators**: 400 trees
- **random_state**: 42 for reproducibility
- **n_jobs**: -1 (use all available cores)

### Expected Metrics

With a properly labeled and balanced dataset:
- **Accuracy**: 85-95%
- **Precision**: 80-90% (minimizing false positives)
- **Recall**: 85-95% (minimizing false negatives)
- **F1-Score**: 82-92%

### Improving Performance

1. **Increase training data**: More labeled URLs improve model generalization
2. **Feature engineering**: Add new features based on attack patterns
3. **Hyperparameter tuning**: Use grid search or random search
4. **Ensemble methods**: Combine multiple models
5. **Regular retraining**: Update model with new threat data

## Contributing

Contributions are welcome. Please ensure:
- New features are well-documented
- Code follows existing style
- Changes are tested with various URL patterns
- Performance impact is considered

## License

This project is provided as-is for educational and organizational use.

## Support

For issues, questions, or contributions, please open an issue on the GitHub repository.

## Acknowledgments

This project demonstrates how machine learning can be applied to URL reputation analysis, mirroring techniques used in enterprise security gateways and email filters.
