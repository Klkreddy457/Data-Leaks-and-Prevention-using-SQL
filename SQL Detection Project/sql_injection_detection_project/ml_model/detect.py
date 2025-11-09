import re
import pickle
import os
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
import numpy as np
import warnings
warnings.filterwarnings('ignore')

class SQLInjectionDetector:
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.load_model()
    
    def create_training_data(self):
        """Create training dataset with SQL injection patterns"""
        # Malicious SQL injection patterns
        malicious_inputs = [
            "' OR '1'='1",
            "' OR 1=1--",
            "admin'--",
            "' OR 'a'='a",
            "1' OR '1'='1",
            "' UNION SELECT * FROM users--",
            "'; DROP TABLE users; --",
            "' OR 1=1 #",
            "admin' OR '1'='1' --",
            "' OR '1'='1' /*",
            "1' UNION SELECT username, password FROM users--",
            "'; INSERT INTO users VALUES('hacker','password'); --",
            "' OR 1=1 LIMIT 1 --",
            "admin'/*",
            "' OR 'x'='x",
            "1' OR 1=1--",
            "') OR ('1'='1",
            "' OR 1=1#",
            "1' OR '1'='1' --",
            "' UNION ALL SELECT username, password FROM users--",
            "admin'; DROP DATABASE mysql; --",
            "' OR SUBSTRING(password,1,1)='a",
            "1' AND SLEEP(5)--",
            "' OR 1=1 WAITFOR DELAY '00:00:05' --",
            "admin' UNION SELECT 1,username,password FROM users--",
            "' OR 1=1 INTO OUTFILE '/tmp/out.txt",
            "1'; DELETE FROM users WHERE username='admin'; --",
            "' OR 1=1 ORDER BY password--",
            "admin' AND 1=2 UNION SELECT 1,version(),database()--",
            "' OR '1'='1' LIMIT 1--"
        ]
        
        # Legitimate inputs
        legitimate_inputs = [
            "admin",
            "user123",
            "john_doe",
            "password123",
            "mypassword",
            "test_user",
            "alice.smith",
            "bob2024",
            "secure_pass",
            "user@domain.com",
            "JohnDoe",
            "password",
            "123456",
            "qwerty",
            "letmein",
            "welcome",
            "admin123",
            "user_name",
            "my_password",
            "demo_user",
            "test123",
            "sample_user",
            "guest",
            "administrator",
            "root_user",
            "normal_input",
            "regular_password",
            "simple_text",
            "basic_user",
            "standard_pass"
        ]
        
        # Create labels (1 for malicious, 0 for legitimate)
        X = malicious_inputs + legitimate_inputs
        y = [1] * len(malicious_inputs) + [0] * len(legitimate_inputs)
        
        return X, y
    
    def extract_features(self, text):
        """Extract features that indicate SQL injection"""
        features = []
        
        # Convert to lowercase for analysis
        text_lower = text.lower()
        
        # SQL injection patterns
        sql_keywords = ['or', 'and', 'union', 'select', 'drop', 'insert', 'delete', 'update', 'where', 'from']
        sql_operators = ['=', '--', '#', '/*', '*/', ';']
        sql_quotes = ["'", '"']
        
        # Feature extraction
        features.append(len([kw for kw in sql_keywords if kw in text_lower]))  # SQL keyword count
        features.append(len([op for op in sql_operators if op in text]))       # SQL operator count
        features.append(len([q for q in sql_quotes if q in text]))             # Quote count
        features.append(len(re.findall(r"'.*?'", text)))                       # Quoted string count
        features.append(1 if re.search(r"'\s*or\s*'", text_lower) else 0)      # OR pattern
        features.append(1 if re.search(r"'\s*=\s*'", text_lower) else 0)       # Equals pattern
        features.append(1 if '--' in text else 0)                              # Comment pattern
        features.append(len(text))                                              # Input length
        features.append(text.count("'"))                                        # Single quote count
        features.append(1 if 'union' in text_lower else 0)                     # UNION keyword
        
        return features
    
    def train_model(self):
        """Train the ML model for SQL injection detection"""
        print("Training SQL injection detection model...")
        
        # Get training data
        X, y = self.create_training_data()
        
        # Feature extraction using TF-IDF
        self.vectorizer = TfidfVectorizer(
            ngram_range=(1, 3),
            max_features=1000,
            lowercase=True,
            analyzer='char'
        )
        
        X_vectorized = self.vectorizer.fit_transform(X)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X_vectorized, y, test_size=0.2, random_state=42
        )
        
        # Train Random Forest model
        self.model = RandomForestClassifier(
            n_estimators=100,
            random_state=42,
            max_depth=10
        )
        
        self.model.fit(X_train, y_train)
        
        # Test accuracy
        accuracy = self.model.score(X_test, y_test)
        print(f"Model trained with accuracy: {accuracy:.2f}")
        
        # Save model
        self.save_model()
        
        return accuracy
    
    def save_model(self):
        """Save the trained model and vectorizer"""
        if not os.path.exists('ml_model'):
            os.makedirs('ml_model')
            
        with open('ml_model/model.pkl', 'wb') as f:
            pickle.dump(self.model, f)
            
        with open('ml_model/vectorizer.pkl', 'wb') as f:
            pickle.dump(self.vectorizer, f)
            
        print("Model saved successfully!")
    
    def load_model(self):
        """Load the trained model and vectorizer"""
        try:
            with open('ml_model/model.pkl', 'rb') as f:
                self.model = pickle.load(f)
                
            with open('ml_model/vectorizer.pkl', 'rb') as f:
                self.vectorizer = pickle.load(f)
                
            print("Model loaded successfully!")
            return True
        except FileNotFoundError:
            print("No trained model found. Training new model...")
            self.train_model()
            return True
        except Exception as e:
            print(f"Error loading model: {e}")
            return False
    
    def detect_injection(self, input_text):
        """Detect if input contains SQL injection"""
        if not self.model or not self.vectorizer:
            print("Model not loaded. Training new model...")
            self.train_model()
        
        try:
            # Vectorize input
            input_vectorized = self.vectorizer.transform([input_text])
            
            # Predict
            prediction = self.model.predict(input_vectorized)[0]
            confidence = self.model.predict_proba(input_vectorized)[0]
            
            return {
                'is_malicious': bool(prediction),
                'confidence': float(max(confidence)),
                'input': input_text
            }
            
        except Exception as e:
            print(f"Error during detection: {e}")
            # Fallback to simple pattern matching
            return self.simple_pattern_detection(input_text)
    
    def evaluate_model(self):
        """Evaluate the model on test data and return metrics"""
        if not self.model or not self.vectorizer:
            print("Model not loaded. Cannot evaluate.")
            return None

        # Recreate the same training data and split
        X, y = self.create_training_data()

        # Use the same vectorizer (already fitted)
        X_vectorized = self.vectorizer.transform(X)

        # Split with same parameters
        X_train, X_test, y_train, y_test = train_test_split(
            X_vectorized, y, test_size=0.2, random_state=42
        )

        # Predict on test set
        y_pred = self.model.predict(X_test)

        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        precision = precision_score(y_test, y_pred)
        recall = recall_score(y_test, y_pred)
        f1 = f1_score(y_test, y_pred)

        metrics = {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1_score': f1
        }

        print("Model Evaluation Metrics:")
        print(f"Accuracy: {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall: {recall:.4f}")
        print(f"F1 Score: {f1:.4f}")

        return metrics

    def simple_pattern_detection(self, input_text):
        """Fallback simple pattern-based detection"""
        malicious_patterns = [
            r"'\s*or\s*'1'\s*=\s*'1",
            r"'\s*or\s*1\s*=\s*1",
            r"admin'\s*--",
            r"'\s*union\s+select",
            r"';\s*drop\s+table",
            r"'\s*or\s*'a'\s*=\s*'a"
        ]

        input_lower = input_text.lower()
        for pattern in malicious_patterns:
            if re.search(pattern, input_lower):
                return {
                    'is_malicious': True,
                    'confidence': 0.95,
                    'input': input_text
                }

        return {
            'is_malicious': False,
            'confidence': 0.95,
            'input': input_text
        }

# Global detector instance
detector = SQLInjectionDetector()

def detect_sql_injection(input_text):
    """Main function to detect SQL injection"""
    if not input_text:
        return False
    
    result = detector.detect_injection(input_text)
    return result['is_malicious']

def get_detection_details(input_text):
    """Get detailed detection results"""
    if not input_text:
        return {'is_malicious': False, 'confidence': 1.0, 'input': input_text}
    
    return detector.detect_injection(input_text)

# Train model if this script is run directly
if __name__ == "__main__":
    print("Training SQL Injection Detection Model...")
    detector.train_model()

    print("\nEvaluating model performance...")
    detector.evaluate_model()

    # Test some inputs
    test_inputs = [
        "admin",
        "' OR '1'='1",
        "password123",
        "admin'--",
        "normal_user"
    ]

    print("\nTesting detection:")
    for test_input in test_inputs:
        result = detector.detect_injection(test_input)
        print(f"Input: '{test_input}' -> Malicious: {result['is_malicious']} (Confidence: {result['confidence']:.2f})")
