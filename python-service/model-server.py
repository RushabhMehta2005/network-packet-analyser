import sys
import joblib
import xgboost as xgb
import pandas as pd
from flask import Flask, request, jsonify

# --- Global Variables ---
model = None
scaler = None
model_columns = None
app = Flask(__name__)

# --- Helper Functions ---

def load_artifacts():
    """Loads model, scaler, and columns at startup."""
    global model, scaler, model_columns
    
    print("Loading model artifacts...")
    try:
        model = xgb.XGBClassifier()
        model.load_model('xgb_model.json')
        print("XGBoost model loaded.")
    except Exception as e:
        print(f"FATAL: Could not load 'xgb_model.json'. Error: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        scaler = joblib.load('scaler.joblib')
        print("Scaler loaded.")
    except Exception as e:
        print(f"FATAL: Could not load 'scaler.joblib'. Error: {e}", file=sys.stderr)
        sys.exit(1)

    try:
        with open('column_order.txt', 'r') as f:
            model_columns = [line.strip() for line in f if line.strip()]
        print(f"Loaded {len(model_columns)} column names.")
    except Exception as e:
        print(f"FATAL: Could not load 'column_order.txt'. Error: {e}", file=sys.stderr)
        sys.exit(1)

def make_prediction(raw_data_dict):
    """
    Processes the raw request data and returns a prediction.
    Input `raw_data_dict` has 26 original features (proto: "tcp", etc.)
    """
    try:
        # 1. Convert dictionary to a DataFrame
        data_df = pd.DataFrame(raw_data_dict, index=[0])

        # 2. Preprocess: One-hot encoding
        data_encoded = pd.get_dummies(data_df)
        
        # 3. Align columns to the 45 training columns
        #    This is the most critical step. It adds missing one-hot columns
        #    (with 0) and drops any new, unseen categories.
        data_encoded = data_encoded.reindex(columns=model_columns, fill_value=0)

        # 4. Preprocess: Scale the data
        #    USE .transform(), NOT .fit_transform()
        data_scaled = scaler.transform(data_encoded)

        # 5. Make prediction
        prediction = model.predict(data_scaled)
        probability = model.predict_proba(data_scaled)[:, 1] # Prob of class 1 (attack)

        return {
            "prediction": int(prediction[0]),
            "attack_probability": float(probability[0])
        }
    except Exception as e:
        print(f"Error during prediction: {e}", file=sys.stderr)
        return {"error": str(e)}

# --- API Endpoints ---

@app.route("/predict", methods=["POST"])
def predict_endpoint():
    """Main prediction endpoint."""
    if not request.json:
        return jsonify({"error": "No JSON data provided"}), 400
    
    raw_data = request.json
    
    # We expect the 26 original features, not the 45 encoded ones.
    # The 'make_prediction' function handles the encoding.
    result = make_prediction(raw_data)
    
    if "error" in result:
        return jsonify(result), 500
        
    return jsonify(result)

@app.route("/health", methods=["GET"])
def health_check():
    """Simple health check endpoint."""
    return jsonify({"status": "ok"}), 200

# --- Main ---

if __name__ == "__main__":
    load_artifacts() # Load everything once
    print("Starting Flask server on port 8081...")
    app.run(host='0.0.0.0', port=8081)
