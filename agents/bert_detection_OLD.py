import pandas as pd
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.pipeline import Pipeline
import warnings
warnings.filterwarnings('ignore')


class BertDetection:
    """BERT-like log classification agent for threat detection"""
    
    def __init__(self):
        """Initialize the classifier with training data"""
        self.classifier = Pipeline([
            ('tfidf', TfidfVectorizer(max_features=100, lowercase=True)),
            ('clf', MultinomialNB())
        ])
        self._train_model()
    
    def _train_model(self):
        """Train classifier on synthetic labeled data"""
        training_messages = [
            # Brute force patterns (10)
            "Invalid credentials - attempt",
            "Failed login",
            "Authentication failed",
            "Access denied",
            "Login failed multiple times",
            "Invalid credentials - attempt 1",
            "Invalid credentials - attempt 2",
            "Invalid credentials - attempt 3",
            "Invalid credentials - attempt 4",
            "Invalid credentials - attempt 5",
            # Malware patterns (14)
            "Blocked suspicious.exe execution",
            "Blocked malware.sys loading",
            "Blocked ransomware.exe",
            "Blocked crypto_miner.dll",
            "Blocked trojan.exe",
            "Blocked spyware.bin",
            "Blocked backdoor.exe",
            "Blocked rootkit.sys",
            "Blocked worm.exe",
            "Blocked botnet.dll",
            "Blocked virus.exe",
            "Blocked adware.scr",
            "Blocked loader.exe",
            "Blocked injector.dll",
            # Normal patterns (13)
            "User login successful",
            "Accessed report.pdf",
            "Connected to file server",
            "Downloaded dataset.xlsx",
            "Started application",
            "Upload completed",
            "Sync completed",
            "Modified document.docx",
            "Service running normally",
            "Connection established",
            "Transfer successful",
            "Task completed",
            "Process completed",
        ]
        
        labels = (
            [0] * 10 +  # brute_force
            [1] * 14 +  # malware
            [2] * 13    # normal
        )
        
        self.classifier.fit(training_messages, labels)
        self.label_map = {0: 'brute_force', 1: 'malware', 2: 'normal'}
    
    def _classify_message(self, message):
        """Classify single message and return class + confidence"""
        try:
            probabilities = self.classifier.predict_proba([message])[0]
            pred_class = self.classifier.predict([message])[0]
            confidence = probabilities[pred_class]
            return self.label_map[pred_class], float(confidence)
        except:
            return 'normal', 0.5
    
    def _get_severity(self, bert_class, confidence):
        """Map classification to severity level"""
        if bert_class == 'brute_force':
            return 'HIGH' if confidence > 0.7 else 'MEDIUM'
        elif bert_class == 'malware':
            return 'HIGH' if confidence > 0.7 else 'MEDIUM'
        else:
            return 'LOW'
    
    def detect(self, df):
        """
        Classify logs using BERT-like model
        
        Input: DataFrame with columns [timestamp, user, ip, event_type, status, raw_message]
        Output: Same DataFrame + 3 new columns [bert_class, bert_confidence, severity]
        """
        df = df.copy()
        
        # Classify each raw_message
        classifications = []
        confidences = []
        severities = []
        
        for message in df['raw_message']:
            bert_class, confidence = self._classify_message(message)
            severity = self._get_severity(bert_class, confidence)
            
            classifications.append(bert_class)
            confidences.append(confidence)
            severities.append(severity)
        
        # Add new columns
        df['bert_class'] = classifications
        df['bert_confidence'] = confidences
        df['severity'] = severities
        
        return df


def bert_detect(df):
    """Public function to run BERT detection"""
    detector = BertDetection()
    return detector.detect(df)
