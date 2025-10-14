import pandas as pd
from sklearn.model_selection import train_test_split

# Load feature dataset
df = pd.read_csv("expanded_features.csv")

# Features (X) and Labels (y)
X = df.drop("label", axis=1)  # assuming you have a "label" column
y = df["label"]

# Split into 70% train, 30% test
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.3, random_state=42)

# Save
X_train.to_csv("X_train.csv", index=False)
X_test.to_csv("X_test.csv", index=False)
y_train.to_csv("y_train.csv", index=False)
y_test.to_csv("y_test.csv", index=False)

print("✅ Dataset split complete: Train/Test CSVs saved")
