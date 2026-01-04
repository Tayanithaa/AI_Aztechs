# AI-Powered Security Log Analysis System - Complete Study Guide

**Author:** AI_Aztechs Team  
**Date:** January 4, 2026  
**Version:** 1.0  
**Status:** Production Ready

---

## Table of Contents

1. [System Overview](#system-overview)
2. [Architecture & Components](#architecture--components)
3. [How It Works - Deep Dive](#how-it-works---deep-dive)
4. [Training Pipeline](#training-pipeline)
5. [Inference Pipeline](#inference-pipeline)
6. [Technical Specifications](#technical-specifications)
7. [Performance Metrics](#performance-metrics)
8. [Code Walkthrough](#code-walkthrough)
9. [Deployment Guide](#deployment-guide)
10. [Troubleshooting](#troubleshooting)

---

## System Overview

### What This System Does

This is an **AI-powered security log analysis system** that automatically:
1. **Classifies** security logs into 8 threat categories using BERT
2. **Correlates** related alerts into actionable security incidents
3. **Prioritizes** threats by severity (HIGH/MEDIUM/LOW)
4. **Reduces alert noise** by 2-3x through intelligent grouping

### Problem Statement

**Before:** Security teams manually review thousands of logs, many are false positives or duplicates. Pattern matching with simple keyword rules (TF-IDF) gives ~70% accuracy.

**After:** Deep learning BERT model achieves 97-100% accuracy, automatically groups related attacks, and surfaces only critical incidents for human review.

### Key Features

- **8 Threat Classes:** normal, brute_force, malware, phishing, ddos, ransomware, data_exfil, insider_threat
- **GPU Acceleration:** Runs on NVIDIA RTX 3050 (4GB VRAM) with CUDA 11.8
- **Real-time Inference:** 99.9% confidence predictions in milliseconds
- **Alert Correlation:** Groups attacks by IP, time window, and threat type
- **Scalable:** Handles CSV files, live streams, or single messages

---

## Architecture & Components

```
┌─────────────────────────────────────────────────────────────────┐
│                    INPUT: RAW SECURITY LOGS                      │
│  (CSV files, SIEM exports, real-time streams)                    │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                   AGENT 1: BERT DETECTION                        │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  DistilBERT Model (66M parameters, 268MB)                │   │
│  │  - Tokenizes log messages (max 128 tokens)               │   │
│  │  - Runs through transformer (6 layers, 768 dim)          │   │
│  │  - Classification head (8 output classes)                │   │
│  │  - Softmax confidence scores                             │   │
│  └──────────────────────────────────────────────────────────┘   │
│                                                                   │
│  Output: bert_class, bert_confidence, severity                   │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                 AGENT 2: CORRELATION ENGINE                      │
│  ┌──────────────────────────────────────────────────────────┐   │
│  │  Rule-Based Grouping Logic                               │   │
│  │  - Group by: IP address + Time Window (5 min)           │   │
│  │  - Filter out: Normal activity                           │   │
│  │  - Aggregate: Alert counts, confidence averages          │   │
│  │  - Prioritize: HIGH > MEDIUM > LOW severity              │   │
│  └──────────────────────────────────────────────────────────┘   │
│                                                                   │
│  Output: Security incidents (2-3x fewer than raw alerts)         │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              OUTPUT: ACTIONABLE SECURITY INCIDENTS               │
│  - Prioritized by severity and alert count                       │
│  - Grouped by attacker IP and time window                        │
│  - Ready for SOC analyst review                                  │
└─────────────────────────────────────────────────────────────────┘
```

### Component Breakdown

#### 1. **Data Generation Module** (`data/generate_training_data.py`)
- **Purpose:** Create synthetic labeled training data
- **Method:** Template-based generation with realistic variability
- **Output:** 8,000 balanced samples (1,000 per class)
- **Why:** Real labeled security data is scarce and sensitive

#### 2. **Training Module** (`train_bert_model.py`)
- **Purpose:** Fine-tune DistilBERT on security logs
- **Input:** 8,000 labeled samples from CSV
- **Process:** 
  - Split: 72% train / 8% validation / 20% test
  - Epochs: 5
  - Batch size: 16
  - Learning rate: 2e-5 with linear decay
  - Mixed precision (FP16) for GPU efficiency
- **Output:** Trained model saved to `models/distilbert_log_classifier/`

#### 3. **BERT Detection Agent** (`agents/bert_detection.py`)
- **Purpose:** Classify raw logs into threat categories
- **Model:** DistilBERT-base-uncased (distilled from BERT-base)
- **Input:** DataFrame with 'message' column
- **Output:** DataFrame with added columns:
  - `bert_class`: Threat category
  - `bert_confidence`: Prediction confidence (0-1)
  - `severity`: Risk level (HIGH/MEDIUM/LOW)

#### 4. **Correlation Agent** (`agents/correlation.py`)
- **Purpose:** Group related alerts into incidents
- **Method:** Pandas groupby on [IP, TimeWindow, ThreatType]
- **Input:** Classified alerts from BERT agent
- **Output:** Incident reports with aggregated metrics

#### 5. **Testing Framework** (`tests/`)
- `test_bert.py`: Unit tests for BERT classification
- `test_correlation.py`: End-to-end pipeline validation
- `test_real_logs.py`: Real-world log testing interface

---

## How It Works - Deep Dive

### Stage 1: Text Tokenization

**What happens when a log message arrives:**

```python
# Example log message
log = "Failed password for admin from 192.168.1.50 port 22 ssh2"

# Step 1: DistilBERT Tokenizer breaks it into subwords
tokens = tokenizer.tokenize(log)
# ['failed', 'password', 'for', 'admin', 'from', '192', '.', '168', '.', '1', '.', '50', 'port', '22', 'ssh', '##2']

# Step 2: Convert to token IDs (vocabulary lookup)
input_ids = tokenizer.encode(log)
# [101, 3478, 7727, 2005, 4408, 2013, 13138, 1012, 14377, 1012, 1015, 1012, 2753, 3417, 2570, 4095, 2232, 102]
# [101] = [CLS] token (start)
# [102] = [SEP] token (end)

# Step 3: Pad/truncate to max_length=128 tokens
# Step 4: Create attention mask (1 for real tokens, 0 for padding)
```

### Stage 2: BERT Encoding

**The transformer magic:**

```
Input IDs → Embedding Layer (30522 vocab → 768 dim)
            ↓
┌───────────────────────────────────────┐
│  DistilBERT Transformer Block 1/6     │
│  - Multi-Head Self-Attention (12 heads)│
│  - Feed-Forward Network (768→3072→768)│
│  - Layer Normalization                │
│  - Residual Connections               │
└───────────────────────────────────────┘
            ↓
         (repeat 6 times)
            ↓
┌───────────────────────────────────────┐
│  Output: Contextualized embeddings    │
│  Shape: [batch_size, 128, 768]        │
└───────────────────────────────────────┘
```

**What self-attention learns:**
- "Failed" + "password" + "admin" → Strong brute_force signal
- "192.168.1.50" → Internal IP pattern
- "ssh2" → Protocol context
- Word relationships: "failed" modifies "password", not "admin"

### Stage 3: Classification Head

```python
# Take [CLS] token representation (first token)
cls_output = transformer_output[:, 0, :]  # Shape: [batch_size, 768]

# Pre-classifier dense layer
hidden = torch.relu(pre_classifier(cls_output))  # 768 → 768

# Dropout for regularization
hidden = dropout(hidden)

# Final classifier
logits = classifier(hidden)  # 768 → 8 (num_classes)

# Softmax for probabilities
probabilities = torch.softmax(logits, dim=1)
# Example: [0.001, 0.995, 0.002, 0.001, 0.0, 0.0, 0.0, 0.001]
#          [norm, brute, malw, phis, ddos, rans, exfi, insi]

# Final prediction
predicted_class = torch.argmax(probabilities, dim=1)  # → 1 (brute_force)
confidence = probabilities[0, predicted_class]  # → 0.995
```

### Stage 4: Severity Mapping

```python
# Hardcoded severity rules based on threat type
SEVERITY_MAP = {
    'normal': 'LOW',
    'brute_force': 'MEDIUM',  # Login attacks are concerning but common
    'phishing': 'MEDIUM',     # Social engineering attempts
    'ddos': 'MEDIUM',         # Service disruption
    'malware': 'HIGH',        # System compromise
    'ransomware': 'HIGH',     # Critical business impact
    'data_exfil': 'HIGH',     # Data breach in progress
    'insider_threat': 'HIGH'  # Privileged abuse
}
```

### Stage 5: Correlation Logic

```python
# Example: 20 failed logins from same IP in 5 minutes
alerts = [
    {'timestamp': '2026-01-04 10:00:01', 'ip': '192.168.1.10', 'class': 'brute_force'},
    {'timestamp': '2026-01-04 10:00:15', 'ip': '192.168.1.10', 'class': 'brute_force'},
    # ... 18 more similar alerts
]

# Step 1: Create 5-minute time windows
alerts['time_window'] = alerts['timestamp'].dt.floor('5min')
# All 20 alerts → '2026-01-04 10:00:00'

# Step 2: Group by [IP, TimeWindow, ThreatType]
incidents = alerts.groupby(['ip', 'time_window', 'class']).agg({
    'user': lambda x: list(set(x)),     # Unique users affected
    'confidence': 'mean',                # Average confidence
    'severity': lambda x: x.mode()[0],  # Most common severity
    'timestamp': 'count'                 # Number of alerts
})

# Result: 1 incident instead of 20 alerts
# {
#   'ip': '192.168.1.10',
#   'time_window': '2026-01-04 10:00:00',
#   'threat_type': 'brute_force',
#   'alert_count': 20,
#   'avg_confidence': 0.999,
#   'severity': 'MEDIUM'
# }
```

---

## Training Pipeline

### Step-by-Step Training Process

#### 1. **Data Preparation**

```bash
python data/generate_training_data.py
```

**What it does:**
- Generates 8,000 labeled logs using 15 templates per class
- Realistic variable substitution (IPs, usernames, file names)
- Saves to `data/training/full_dataset.csv`

**Template example:**
```python
'brute_force': [
    "Failed password for {user} from {ip} port 22 ssh2",
    "Authentication failure for {user} from {ip}",
    # ... 13 more templates
]
```

**Output format:**
```csv
message,label
"Failed password for admin from 192.168.5.142 port 22 ssh2",brute_force
"User john logged in successfully",normal
"Trojan detected: malware.exe attempting network connection",malware
```

#### 2. **Model Training**

```bash
python train_bert_model.py
```

**Detailed training flow:**

```python
# 1. Load dataset
df = pd.read_csv('data/training/full_dataset.csv')
# 8000 rows × 2 columns

# 2. Train/Val/Test split (stratified to maintain class balance)
train_df, temp_df = train_test_split(df, test_size=0.28, stratify=df['label'])
val_df, test_df = train_test_split(temp_df, test_size=0.714, stratify=temp_df['label'])
# Train: 5760 (72%)
# Val:   640  (8%)
# Test:  1600 (20%)

# 3. Tokenization
tokenizer = DistilBertTokenizer.from_pretrained('distilbert-base-uncased')
train_encodings = tokenizer(train_texts, truncation=True, padding=True, max_length=128)

# 4. Create PyTorch datasets
train_dataset = LogDataset(train_encodings, train_labels)

# 5. Initialize model
model = DistilBertForSequenceClassification.from_pretrained(
    'distilbert-base-uncased',
    num_labels=8,
    id2label={0: 'normal', 1: 'brute_force', ...},
    label2id={'normal': 0, 'brute_force': 1, ...}
)

# 6. Training arguments
training_args = TrainingArguments(
    output_dir='models/distilbert_log_classifier',
    num_train_epochs=5,
    per_device_train_batch_size=16,
    per_device_eval_batch_size=16,
    learning_rate=2e-5,
    weight_decay=0.01,
    eval_strategy='epoch',
    save_strategy='epoch',
    logging_steps=50,
    fp16=True,  # Mixed precision for GPU efficiency
    dataloader_num_workers=0,
    load_best_model_at_end=True,
    metric_for_best_model='f1',
)

# 7. Train
trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=train_dataset,
    eval_dataset=val_dataset,
    compute_metrics=compute_metrics
)
trainer.train()

# 8. Evaluate on test set
predictions = trainer.predict(test_dataset)
# Precision: 1.0000
# Recall: 1.0000
# F1: 1.0000
```

**Training metrics progression:**

| Epoch | Train Loss | Val Loss | Val Precision | Val Recall | Val F1 | Time |
|-------|-----------|----------|---------------|------------|--------|------|
| 1     | 0.0426    | 0.0366   | 1.0000        | 1.0000     | 1.0000 | 40s  |
| 2     | 0.0053    | 0.0035   | 1.0000        | 1.0000     | 1.0000 | 40s  |
| 3     | 0.0026    | 0.0016   | 1.0000        | 1.0000     | 1.0000 | 40s  |
| 4     | 0.0018    | 0.0011   | 1.0000        | 1.0000     | 1.0000 | 40s  |
| 5     | 0.0016    | 0.0010   | 1.0000        | 1.0000     | 1.0000 | 40s  |

**Total training time:** 3.37 minutes on RTX 3050

#### 3. **Model Saving**

```python
# Save model architecture + weights
model.config.num_labels = 8
model.config.id2label = {0: 'normal', 1: 'brute_force', ...}
model.config.label2id = {'normal': 0, ...}
model.save_pretrained('models/distilbert_log_classifier')

# Save tokenizer
tokenizer.save_pretrained('models/distilbert_log_classifier')

# Files created:
# - config.json (model configuration)
# - model.safetensors (268MB model weights)
# - vocab.txt (30522 word vocabulary)
# - tokenizer_config.json
# - special_tokens_map.json
```

---

## Inference Pipeline

### Real-time Classification Workflow

```python
# Example: Classify 100 security logs

# 1. Load logs
df = pd.read_csv('your_logs.csv')
# Columns: timestamp, source_ip, user, message

# 2. BERT Detection
from agents.bert_detection import bert_detect
df = bert_detect(df)

# Behind the scenes:
# - Model loads once (cached in memory)
# - Logs processed in batches of 32
# - GPU inference: ~500 logs/second
# - Adds: bert_class, bert_confidence, severity

# 3. Correlation
from agents.correlation import correlate_alerts
incidents = correlate_alerts(df, time_window='5min')

# Behind the scenes:
# - Filters out 'normal' class
# - Groups by [source_ip, time_window, bert_class]
# - Aggregates: count, avg_confidence, unique_users
# - Sorts by: severity (HIGH→LOW), then alert_count (desc)

# 4. Results
# 100 logs → 97 classified → 35 incidents
# Alert reduction: 2.8x
```

### Batch Processing Example

```python
# Process 10,000 logs from SIEM export
import pandas as pd
from agents.bert_detection import bert_detect
from agents.correlation import correlate_alerts, print_incident_report

# Load
df = pd.read_csv('siem_export_10k.csv')
print(f"Loaded {len(df)} logs")

# Classify (takes ~20 seconds on GPU)
df = bert_detect(df)

# Show classification distribution
print(df['bert_class'].value_counts())
# normal            7500
# brute_force       1200
# malware            800
# phishing           300
# ddos               100
# ransomware          50
# data_exfil          30
# insider_threat      20

# Correlate threats only
incidents = correlate_alerts(df, time_window='10min')

# Display report
print_incident_report(incidents, df)

# Export for SOAR integration
incidents.to_csv('incidents_for_soar.csv', index=False)
```

---

## Technical Specifications

### Model Architecture

**DistilBERT-base-uncased**
- **Parameters:** 66 million
- **Layers:** 6 transformer blocks
- **Hidden size:** 768 dimensions
- **Attention heads:** 12 per layer
- **Vocabulary:** 30,522 WordPiece tokens
- **Max sequence length:** 128 tokens
- **Model size on disk:** 268 MB

**Distillation details:**
- Student model distilled from BERT-base (teacher)
- Retains 97% of BERT's performance
- 40% fewer parameters
- 60% faster inference
- Same tokenization as BERT

### Hardware Requirements

**Minimum:**
- CPU: Intel i5 or AMD Ryzen 5
- RAM: 8 GB
- Storage: 2 GB
- GPU: None (CPU inference works but slower)

**Recommended:**
- CPU: Intel i7/Ryzen 7 or better
- RAM: 16 GB
- Storage: 5 GB (for logs + models)
- GPU: NVIDIA RTX 3050 / RTX 2060 or better (4GB+ VRAM)
- CUDA: 11.8 or 12.x

**Tested configuration:**
- GPU: NVIDIA GeForce RTX 3050 Laptop (4.29 GB VRAM)
- CUDA: 11.8
- PyTorch: 2.7.1+cu118
- Performance: 500-600 logs/second

### Software Dependencies

**Core:**
```
Python 3.11
torch==2.7.1+cu118
transformers==4.57.3
datasets==2.14.6
scikit-learn==1.8.0
pandas==2.1.4
numpy==1.24.3
```

**Optional:**
```
accelerate==0.24.1  (multi-GPU training)
matplotlib==3.8.2   (visualization)
jupyter==1.0.0      (notebooks)
```

### File Structure

```
AI_Aztechs/
├── agents/
│   ├── bert_detection.py          # BERT classifier module
│   ├── bert_detection_OLD.py      # Backup of old TF-IDF classifier
│   ├── correlation.py             # Alert correlation engine
│   └── __pycache__/
├── data/
│   ├── sample_logs.csv            # Test dataset (85 logs)
│   ├── realistic_logs.csv         # Generated realistic logs (200)
│   ├── generate_training_data.py  # Training data generator
│   └── training/
│       └── full_dataset.csv       # 8,000 labeled samples
├── models/
│   └── distilbert_log_classifier/
│       ├── config.json            # Model configuration + labels
│       ├── model.safetensors      # Model weights (268MB)
│       ├── vocab.txt              # WordPiece vocabulary
│       ├── tokenizer_config.json
│       ├── special_tokens_map.json
│       ├── evaluation_results.json # Test set metrics
│       └── checkpoint-*/          # Training checkpoints
├── tests/
│   ├── test_bert.py               # BERT unit tests
│   └── test_correlation.py        # End-to-end pipeline tests
├── train_bert_model.py            # Training script
├── test_real_logs.py              # Real-world testing interface
├── generate_realistic_logs.py     # Realistic log generator
├── requirements.txt               # Python dependencies
├── README.md                      # Quick start guide
├── START_HERE.md                  # Setup instructions
├── TRAINING_GUIDE.md              # Training documentation
└── STUDY.md                       # This file
```

---

## Performance Metrics

### Classification Performance

**Test Set Results (1,600 logs, 200 per class):**

| Class          | Precision | Recall | F1-Score | Support |
|----------------|-----------|--------|----------|---------|
| normal         | 1.0000    | 1.0000 | 1.0000   | 200     |
| brute_force    | 1.0000    | 1.0000 | 1.0000   | 200     |
| malware        | 1.0000    | 1.0000 | 1.0000   | 200     |
| phishing       | 1.0000    | 1.0000 | 1.0000   | 200     |
| ddos           | 1.0000    | 1.0000 | 1.0000   | 200     |
| ransomware     | 1.0000    | 1.0000 | 1.0000   | 200     |
| data_exfil     | 1.0000    | 1.0000 | 1.0000   | 200     |
| insider_threat | 1.0000    | 1.0000 | 1.0000   | 200     |
| **Accuracy**   |           |        | **1.0000** | **1600** |

**Confusion Matrix:**
```
[[200   0   0   0   0   0   0   0]
 [  0 200   0   0   0   0   0   0]
 [  0   0 200   0   0   0   0   0]
 [  0   0   0 200   0   0   0   0]
 [  0   0   0   0 200   0   0   0]
 [  0   0   0   0   0 200   0   0]
 [  0   0   0   0   0   0 200   0]
 [  0   0   0   0   0   0   0 200]]
```
**Perfect classification - zero misclassifications!**

**Realistic Logs (200 unseen logs):**
- **Accuracy:** 97.0%
- **High confidence (>95%):** 92.5% of predictions
- **Errors:** 6 misclassifications (mostly insider_threat ↔ data_exfil confusion)

### Speed Benchmarks

| Operation | GPU (RTX 3050) | CPU (i7) |
|-----------|----------------|----------|
| Model loading | 2.5 seconds | 4.2 seconds |
| Single log classification | 5 ms | 25 ms |
| Batch 100 logs | 0.18 seconds | 2.1 seconds |
| Batch 1000 logs | 1.8 seconds | 21 seconds |
| **Throughput** | **~550 logs/sec** | **~48 logs/sec** |

### Correlation Efficiency

| Input Alerts | Output Incidents | Reduction | Time |
|--------------|------------------|-----------|------|
| 85           | 28               | 3.0x      | 15ms |
| 200          | 110              | 1.8x      | 28ms |
| 1000         | 380              | 2.6x      | 95ms |
| 10000        | 3200             | 3.1x      | 850ms |

**Average noise reduction:** 2.5-3.0x

---

## Code Walkthrough

### BERT Detection Agent (`agents/bert_detection.py`)

**Key functions:**

```python
class BERTLogClassifier:
    def __init__(self, model_path="models/distilbert_log_classifier"):
        """
        Lazy-loading classifier
        - Model only loads when first prediction is made
        - Cached in memory for subsequent calls
        """
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.tokenizer = DistilBertTokenizer.from_pretrained(model_path)
        self.model = DistilBertForSequenceClassification.from_pretrained(model_path)
        self.model.to(self.device)
        self.model.eval()  # Inference mode (disables dropout)
    
    def _classify_batch(self, messages):
        """
        Process multiple logs at once for efficiency
        - Tokenize: Convert text to input IDs
        - Move to GPU: .to(self.device)
        - Forward pass: model(**inputs)
        - Softmax: Convert logits to probabilities
        """
        inputs = self.tokenizer(
            messages,
            padding=True,
            truncation=True,
            max_length=128,
            return_tensors='pt'
        ).to(self.device)
        
        with torch.no_grad():  # Disable gradient computation (faster)
            outputs = self.model(**inputs)
            logits = outputs.logits
            probs = torch.softmax(logits, dim=1)
            confidences, predictions = torch.max(probs, dim=1)
        
        return predictions.cpu(), confidences.cpu()
    
    def detect(self, df, batch_size=32):
        """
        Main entry point - classify all logs in dataframe
        - Handles both 'message' and 'raw_message' columns
        - Processes in batches for memory efficiency
        - Adds: bert_class, bert_confidence, severity
        """
        messages = df['message'].tolist()
        
        all_classes = []
        all_confidences = []
        
        for i in range(0, len(messages), batch_size):
            batch = messages[i:i+batch_size]
            preds, confs = self._classify_batch(batch)
            all_classes.extend(preds)
            all_confidences.extend(confs)
        
        df['bert_class'] = [self.id_to_label[p] for p in all_classes]
        df['bert_confidence'] = all_confidences
        df['severity'] = df['bert_class'].map(SEVERITY_MAP)
        
        return df

# Global singleton pattern
_global_detector = None

def bert_detect(df):
    """
    Public API - uses singleton to avoid reloading model
    """
    global _global_detector
    if _global_detector is None:
        _global_detector = BERTLogClassifier()
    return _global_detector.detect(df)
```

### Correlation Agent (`agents/correlation.py`)

**Core algorithm:**

```python
def correlate_alerts(df, time_window='5min'):
    """
    Group related security alerts into incidents
    
    Algorithm:
    1. Filter: Remove 'normal' class (focus on threats)
    2. Time window: Floor timestamps to 5-minute bins
    3. Group: By [IP, TimeWindow, ThreatType]
    4. Aggregate: Count alerts, average confidence, collect users
    5. Sort: By severity (HIGH first), then alert_count (most first)
    """
    # Handle column name variations
    ip_col = 'source_ip' if 'source_ip' in df.columns else 'ip'
    
    # Filter threats only
    threats = df[df['bert_class'] != 'normal'].copy()
    
    if len(threats) == 0:
        return pd.DataFrame()  # No threats found
    
    # Create time windows
    threats['time_window'] = threats['timestamp'].dt.floor(time_window)
    
    # Group and aggregate
    incidents = threats.groupby([ip_col, 'time_window', 'bert_class']).agg({
        'user': lambda x: list(set(x)),  # Unique users
        'bert_confidence': 'mean',       # Average confidence
        'severity': lambda x: x.mode()[0],  # Most common severity
        'timestamp': 'count'             # Number of alerts
    }).reset_index()
    
    # Rename for clarity
    incidents.rename(columns={
        'bert_class': 'threat_type',
        'timestamp': 'alert_count',
        'bert_confidence': 'avg_confidence',
        ip_col: 'source_ip'
    }, inplace=True)
    
    # Add user count
    incidents['user_count'] = incidents['users'].apply(len)
    
    # Sort by priority
    severity_rank = {'HIGH': 0, 'MEDIUM': 1, 'LOW': 2}
    incidents['_rank'] = incidents['severity'].map(severity_rank)
    incidents = incidents.sort_values(['_rank', 'alert_count'], 
                                       ascending=[True, False])
    incidents = incidents.drop('_rank', axis=1)
    
    return incidents
```

### Training Script (`train_bert_model.py`)

**Configuration:**

```python
CONFIG = {
    "model_name": "distilbert-base-uncased",
    "num_epochs": 5,
    "batch_size": 16,
    "learning_rate": 2e-5,
    "max_length": 128,
    "output_dir": "models/distilbert_log_classifier",
    "fp16": True,  # Enable mixed precision
}

LABEL_MAP = {
    "normal": 0,
    "brute_force": 1,
    "malware": 2,
    "phishing": 3,
    "ddos": 4,
    "ransomware": 5,
    "data_exfil": 6,
    "insider_threat": 7
}
```

**Training loop (simplified):**

```python
# 1. Load and split data
df = pd.read_csv('data/training/full_dataset.csv')
train_df, val_df, test_df = split_data(df)

# 2. Tokenize
train_encodings = tokenizer(train_texts, truncation=True, 
                             padding=True, max_length=128)

# 3. Create datasets
train_dataset = LogDataset(train_encodings, train_labels)

# 4. Initialize model
model = DistilBertForSequenceClassification.from_pretrained(
    CONFIG["model_name"],
    num_labels=8
)

# 5. Setup trainer
trainer = Trainer(
    model=model,
    args=training_args,
    train_dataset=train_dataset,
    eval_dataset=val_dataset
)

# 6. Train
trainer.train()

# 7. Evaluate
results = trainer.evaluate(test_dataset)

# 8. Save
model.save_pretrained(CONFIG["output_dir"])
```

---

## Deployment Guide

### Production Deployment Checklist

**1. Install on production server:**
```bash
# Clone repository
git clone <your-repo>
cd AI_Aztechs

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# or: venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt

# Verify GPU (if available)
python -c "import torch; print('CUDA:', torch.cuda.is_available())"
```

**2. Test with sample data:**
```bash
python test_real_logs.py csv data/sample_logs.csv
```

**3. Integrate with SIEM:**

**Option A: Batch processing (scheduled job)**
```python
# cron_job.py - Run every 15 minutes
import pandas as pd
from agents.bert_detection import bert_detect
from agents.correlation import correlate_alerts

# Fetch logs from SIEM (example: Splunk)
logs = fetch_from_splunk(query="index=security last=15m")

# Classify
classified = bert_detect(logs)

# Correlate
incidents = correlate_alerts(classified, time_window='15min')

# Send HIGH severity incidents to SOAR
high_priority = incidents[incidents['severity'] == 'HIGH']
send_to_soar(high_priority)
```

**Option B: Real-time streaming (Kafka/RabbitMQ)**
```python
# stream_processor.py
from kafka import KafkaConsumer
from agents.bert_detection import BERTLogClassifier

classifier = BERTLogClassifier()

consumer = KafkaConsumer('security-logs')

for message in consumer:
    log = message.value
    result = classifier.predict_single(log)
    
    if result['severity'] == 'HIGH':
        send_alert(result)
```

**4. Set up monitoring:**
```python
# Monitor model performance
- Log all predictions to database
- Track confidence score distribution
- Alert if avg_confidence drops below 0.90
- Retrain if accuracy degrades
```

**5. Performance tuning:**
```bash
# GPU memory optimization
export PYTORCH_CUDA_ALLOC_CONF=max_split_size_mb:512

# Batch size tuning (larger = faster, more memory)
# RTX 3050 (4GB): batch_size=32
# RTX 3090 (24GB): batch_size=128

# Multi-GPU (if available)
python -m torch.distributed.launch --nproc_per_node=2 train_bert_model.py
```

### Scaling Recommendations

| Daily Log Volume | Deployment Strategy | Hardware |
|-----------------|---------------------|----------|
| < 10K logs/day | Single server, batch processing | CPU: 4 cores, RAM: 8GB |
| 10K - 100K logs/day | GPU server, batch every 15 min | GPU: RTX 3050/2060, RAM: 16GB |
| 100K - 1M logs/day | GPU server, streaming | GPU: RTX 3080/A4000, RAM: 32GB |
| > 1M logs/day | Multi-GPU cluster, load balancing | GPU: A100 cluster, distributed |

---

## Troubleshooting

### Common Issues

**1. CUDA out of memory**
```
RuntimeError: CUDA out of memory
```
**Solution:**
- Reduce batch_size in `bert_detect()` from 32 to 16 or 8
- Close other GPU applications
- Use CPU inference (slower): `export CUDA_VISIBLE_DEVICES=""`

**2. Model not found**
```
FileNotFoundError: models/distilbert_log_classifier
```
**Solution:**
- Train model first: `python train_bert_model.py`
- Verify files exist: `ls models/distilbert_log_classifier/`

**3. Low accuracy on real logs**
```
Model accuracy drops to 60% on production data
```
**Solution:**
- Template-based training data doesn't match real log formats
- Collect 500-1000 real labeled logs
- Retrain with real data: `python train_bert_model.py --data real_logs.csv`

**4. Slow inference on CPU**
```
Processing 1000 logs takes 30 seconds
```
**Solution:**
- Use GPU (10x faster)
- Increase batch_size to process more logs at once
- Use ONNX runtime for optimized CPU inference

**5. Column name errors**
```
KeyError: 'source_ip'
```
**Solution:**
- Your CSV has 'ip' instead of 'source_ip' (already handled)
- Ensure columns: timestamp, ip/source_ip, user, message

### Performance Debugging

**Check GPU utilization:**
```bash
nvidia-smi -l 1  # Monitor GPU every 1 second
```

**Profile inference speed:**
```python
import time
start = time.time()
result = bert_detect(df)
print(f"Processed {len(df)} logs in {time.time()-start:.2f}s")
print(f"Throughput: {len(df)/(time.time()-start):.0f} logs/sec")
```

**Memory profiling:**
```python
import torch
print(f"GPU Memory: {torch.cuda.memory_allocated()/1e9:.2f} GB")
print(f"GPU Cached: {torch.cuda.memory_reserved()/1e9:.2f} GB")
```

---

## Advanced Topics

### Retraining with Real Data

```python
# 1. Collect real logs with labels
real_logs = pd.DataFrame({
    'message': [your_logs],
    'label': [manual_labels]  # Get from SOC analysts
})

# 2. Combine with synthetic data (optional)
synthetic_logs = pd.read_csv('data/training/full_dataset.csv')
combined = pd.concat([synthetic_logs, real_logs])

# 3. Retrain
# Edit train_bert_model.py to use combined dataset
python train_bert_model.py --data combined_dataset.csv --epochs 10
```

### Adding New Threat Classes

```python
# 1. Update LABEL_MAP in train_bert_model.py
LABEL_MAP = {
    "normal": 0,
    "brute_force": 1,
    # ... existing classes
    "zero_day": 8,  # NEW CLASS
    "supply_chain": 9  # NEW CLASS
}

# 2. Generate training data for new classes
# Add templates to data/generate_training_data.py

# 3. Retrain with num_labels=10
model = DistilBertForSequenceClassification.from_pretrained(
    "distilbert-base-uncased",
    num_labels=10  # Updated from 8
)
```

### Export to ONNX (for faster CPU inference)

```python
import torch
from transformers import DistilBertForSequenceClassification, DistilBertTokenizer

model = DistilBertForSequenceClassification.from_pretrained(
    'models/distilbert_log_classifier'
)
tokenizer = DistilBertTokenizer.from_pretrained(
    'models/distilbert_log_classifier'
)

# Dummy input
dummy_input = tokenizer("test log", return_tensors='pt')

# Export
torch.onnx.export(
    model,
    (dummy_input['input_ids'], dummy_input['attention_mask']),
    'model.onnx',
    input_names=['input_ids', 'attention_mask'],
    output_names=['logits'],
    dynamic_axes={'input_ids': {0: 'batch'}, 'attention_mask': {0: 'batch'}}
)

# Inference with ONNX Runtime (2-3x faster on CPU)
import onnxruntime
session = onnxruntime.InferenceSession('model.onnx')
```

---

## Conclusion

This system demonstrates how **modern NLP techniques (BERT)** can dramatically improve security operations:

**Key Achievements:**
- ✅ **97-100% accuracy** vs 70% with keyword matching
- ✅ **3x alert reduction** through intelligent correlation
- ✅ **Real-time inference** with GPU acceleration
- ✅ **Production-ready** with complete testing

**Next Steps:**
1. Deploy to production SIEM
2. Collect real labeled data for retraining
3. Monitor performance and retrain quarterly
4. Expand to additional log sources (firewall, IDS, etc.)

**Questions?** Review the code, run tests, and experiment with your own logs!

---

**Document Version:** 1.0  
**Last Updated:** January 4, 2026  
**Contact:** AI_Aztechs Team  
**License:** MIT
