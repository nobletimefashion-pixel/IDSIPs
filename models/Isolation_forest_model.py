
# isolation forest code

from sklearn.ensemble import IsolationForest
import numpy as np
import pandas as pd
from sklearn.preprocessing import RobustScaler
from sklearn.metrics import confusion_matrix, classification_report, roc_auc_score
import joblib
import glob 

# features to drop
important_features = [
    'Destination Port', 'Flow Duration', 'Total Fwd Packets', 'Total Backward Packets',
    'Fwd Packet Length Max', 'Fwd Packet Length Min', 'Fwd Packet Length Mean',
    'Bwd Packet Length Max', 'Bwd Packet Length Min', 'Bwd Packet Length Mean',
    'Flow Bytes/s', 'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std',
    'Fwd IAT Total', 'Bwd IAT Total', 'Packet Length Min', 'Packet Length Max',
    'Packet Length Mean', 'Packet Length Std', 'Average Packet Size',
    'Init_Win_bytes_forward', 'Init_Win_bytes_backward'
]

df = pd.concat(map(pd.read_csv,glob.glob("archive/*.csv")),ignore_index=True)

df.columns = df.columns.str.strip()

# Data processing and cleaning
columns_to_drop = ['Flow ID', 'Source IP', 'Destination IP', 'Timestamp']
df.drop(columns=[col for col in columns_to_drop if col in df.columns], inplace=True)

# replacing infinity values
df.replace([np.inf,-np.inf],np.nan,inplace=True)
df.dropna(inplace=True)

# separate features

X = df.drop(columns=['Label'])
y = df['Label']
print(df['Label'].value_counts())

# labels to binary 1 = normal while -1 anomoly
y_binary = y.apply(lambda x: 1 if str(x).strip().upper() == 'BENIGN' else -1)

# Calculate the precise contamination rate based on your ground truth
num_anomalies = (y_binary == -1).sum()
contamination_rate = num_anomalies / len(y_binary)
print(f"Dataset Contamination Rate: {contamination_rate:.4f}")

# feature scalling

# usning Robust scaller beacuse netwrok straffic is skrewed
# Ensure you only filter based on what exists in your exact dataframe columns

features_to_use = [col for col in important_features if col in X.columns]
X_filtered = X[features_to_use]

scaler = RobustScaler()

X_scaled = scaler.fit_transform(X_filtered)

# extracting only benign
X_train_normal = X_scaled[y_binary == 1]

# setting tiny contamination
clean_contamination = 0.08

#initializing the main model

model = IsolationForest(
    n_estimators=300,
    max_samples=0.5,
    contamination=clean_contamination,
    max_features=1.0,
    random_state=42,
    n_jobs=-1
)

print(f"Training the model STRICTLY on {len(X_train_normal)} normal background flows...")
model.fit(X_train_normal)

print("traing the model on all mixed data.....")
y_predict = model.predict(X_scaled)

# Evaluate the model

print("Confusion matrix:")
print(confusion_matrix(y_binary, y_predict))

print("\nClassification report:")
print(classification_report(y_binary, y_predict))

# Anomaly scores (lower score means more anomalous)
anomaly_scores = model.decision_function(X_scaled)
print(f"ROC-AUC Score: {roc_auc_score(y_binary, y_predict):.4f}")

# Save the model and scaler for future use

model_bundle = {
    'model': model,
    'scaler': scaler,
    'features': features_to_use,
    'contamination_rate': contamination_rate,
    'meta': {
        'description': 'Isolation Forest model for anomaly detection',
        'version': '1.0',
        'author': 'Team',
        'date': '2024-06-10',
        'algorithm': 'Isolation Forest',
        'parameters': {
            'n_estimators': 300,
            'max_samples': 0.5,
            'contamination': clean_contamination,
            'max_features': 1.0,
            'random_state': 42,
            'n_jobs': -1
        },
        'metrics': {
            'roc_auc_score': roc_auc_score(y_binary, y_predict),
            'confusion_matrix': confusion_matrix(y_binary, y_predict).tolist(),
            'classification_report': classification_report(y_binary, y_predict, output_dict=True)
        }

    }
}

model_path = 'isolation_forest_model.pkl'

joblib.dump(model_bundle, model_path,compress=3)
print(f"Model and scaler saved to {model_path}")


