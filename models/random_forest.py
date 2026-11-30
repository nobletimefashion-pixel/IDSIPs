import joblib
import pandas as pd
import glob
import numpy as np
import matplotlib.pyplot as plt
from sklearn.preprocessing import MinMaxScaler
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier as rf
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
import json

#read dataset

df = pd.concat(map(pd.read_csv,glob.glob("archive/*.csv")),ignore_index=True)

# removing null and empty values
df.columns = df.columns.str.strip()
le = LabelEncoder()


# Drop network identifiers to prevent data leakage/memorization
leakage_cols = ['Flow ID', 'Source IP', 'Destination IP', 'Source Port', 'Destination Port', 'Timestamp']
df.drop(columns=[col for col in leakage_cols if col in df.columns], inplace=True, errors='ignore')

df.replace([np.inf, -np.inf], np.nan, inplace=True)

df.dropna(inplace=True)

df_filled = df.drop_duplicates().copy()
df_filled['Label'] = le.fit_transform(df_filled['Label'])


# feature scalling 

#scaler = MinMaxScaler()


x = df_filled.drop(columns=['Label'])
y = df_filled['Label']

# train and test spliting

x_train, x_test, y_train,y_test = train_test_split(
    x,y,test_size=0.2,random_state=42,stratify=y
)

# handling class imbalance to find middle to safely within ram
print("Handling dataset balancing safely within RAM limits...")

class_counts = y_train.value_counts()
majority_labels = class_counts.idxmax()

max_majority_size = 50000 


rus = RandomUnderSampler(sampling_strategy={majority_labels: max_majority_size}, random_state=42)

x_train, y_train = rus.fit_resample(x_train, y_train)


smote = SMOTE(random_state=42, sampling_strategy='auto', k_neighbors=5)
x_train, y_train = smote.fit_resample(x_train, y_train)

# scaling using minmaxscaler

#x_trained_scaled =   scaler.fit_transform(x_train)

#x_test_scaled = scaler.transform(x_test)


#model training

print("Training the model using Random Forest Classifier")
model = rf(
    n_estimators=200,
    max_depth=20,
    n_jobs=-1,
    random_state=42,
)



model.fit(x_train,y_train)


#Evaluation or testing

y_pred = model.predict(x_test)

print("Accuracy of the model is : ",model.score(x_test,y_test))


# classification report and confusion matrix

print("Classification Report : \n",classification_report(y_test,y_pred))
print("Confusion Matrix : \n",confusion_matrix(y_test,y_pred))




# Sort them from highest to lowest and take the top 10 features based on importance

importances = pd.Series(model.feature_importances_, index=x.columns)
top_features = importances.sort_values(ascending=False).head(10)
print("Top 10 Important Features : \n",top_features)

# 1. create the model specifications to a JSON file
model_specs = {
    "model_type": type(model).__name__,
    "hyperparameters": model.get_params(),
    "features_used": list(x.columns),
    "number_of_features": len(x.columns),
    "training_samples_after_smote": x_train.shape[0],
    "classes_learned": [int(c) for c in model.classes_]
}

# 2. save the model specifications to a JSON file
with open('model_spec.json', 'w') as f:
    json.dump(model_specs, f, indent=4)

print("Model specifications saved to model_spec.json!")



#saving the model and label encoder to disk
print("Saving the model to disk")


joblib.dump(model, 'random_forest_model.pkl')
joblib.dump(le, 'label_encoder.pkl')

print("Model and Label Encoder saved successfully!")