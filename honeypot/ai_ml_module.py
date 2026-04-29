# honeypot/ai_ml_module.py
import logging
import numpy as np
from sklearn.ensemble import IsolationForest
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense

class AIMLModule:
    def __init__(self):
        self.model = IsolationForest(contamination=0.1)
        self.neural_net = self.build_simple_nn()

    def build_simple_nn(self):
        model = Sequential([
            Dense(8, activation='relu', input_shape=(2,)),
            Dense(1, activation='sigmoid')
        ])
        model.compile(optimizer='adam', loss='binary_crossentropy', metrics=['accuracy'])
        return model

    def train_isolation_forest(self, X_train):
        logging.info("[AI-ML] Training Isolation Forest model...")
        self.model.fit(X_train)

    def predict_anomaly(self, X_test):
        logging.info("[AI-ML] Predicting anomalies...")
        return self.model.predict(X_test)

    def train_simple_nn(self, X_train, y_train, epochs=5):
        logging.info("[AI-ML] Training Neural Network...")
        self.neural_net.fit(X_train, y_train, epochs=epochs, verbose=0)

    def predict_threat_level(self, X_new):
        logging.info("[AI-ML] Predicting threat level...")
        return self.neural_net.predict(X_new)
