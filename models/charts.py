import json, joblib
import numpy as np 
import pandas as pd
from sklearn.model_selection import train_test_split
from make_charts import confusion_chart, comparison_chart, importance_chart

meta = json.load(open("model_meta.json"))

rf = joblib.load("random_forest.pkl")        
le = joblib.load("label_encoder.pkl")        

# 1. Load your original combined dataset (Make sure this points to your full dataset!)
df = pd.read_csv("y_test.csv")

# 2. Clean up column names
df.columns = df.columns.str.strip()

# 3. Separate your Features (X) and Target Label (y)
X = df[meta["feature_names"]].copy() 
y = df['Label'] 

# ==================== FIX DATA ISSUES HERE ====================
# A. Replace positive and negative infinities with NaN
X.replace([np.inf, -np.inf], np.nan, inplace=True)

# B. Drop rows containing NaN values from both X and y to keep them aligned
valid_idx = X.notna().all(axis=1)
X = X[valid_idx]
y = y[valid_idx]

# C. ENCODE STRING LABELS TO NUMBERS HERE 
# This converts 'BENIGN'/'DDoS' into 0, 1, 2, etc. to match the model's output
y = le.transform(y)
# ==============================================================

# 4. Recreate the split
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# 5. Run your charts
confusion_chart(y_test, rf.predict(X_test), meta["classes"])
comparison_chart({"Random Forest": rf}, X_test, y_test)
importance_chart(rf, meta["feature_names"])
