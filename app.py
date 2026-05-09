import sys
import os 
import uvicorn
import certifi
import pandas as pd
import datetime
import pymongo

from dotenv import load_dotenv
from fastapi import FastAPI, Request, Response, Form
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.middleware.cors import CORSMiddleware

from Network_Security.exception.exception import NetworkSecurityException
from Network_Security.logging.logger import logging
from Network_Security.utils.main_utils.utils import load_object
from Network_Security.utils.ml_utils.model.estimator import NetworkModel
from Network_Security.utils.ml_utils.risk_engine import RiskAnalysisEngine
from Network_Security.utils.ml_utils.feature_extraction import get_features_from_url

# Load Environment Variables
load_dotenv()
mongo_db_url = os.getenv("MONGODB_URL_KEY")
ca = certifi.where()

# App Initialization
app = FastAPI()
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="./templates")

# Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

risk_engine = RiskAnalysisEngine()

@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")

@app.post("/predict_single")
async def predict_single(request: Request, url: str = Form(...)):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    logging.info(f"[{timestamp}] Incoming scan request for URL: {url}")
    
    try:
        if not url or not url.strip():
            return {"status": "error", "message": "Empty URL provided"}

        # 1. Feature Extraction
        df = get_features_from_url(url)
        
        # 2. ML Prediction
        preprocesor = load_object("Final_model/preprocessor.pkl")
        final_model = load_object("Final_model/model.pkl")
        network_model = NetworkModel(preprocessor=preprocesor, model=final_model)
        
        y_pred = network_model.predict(df)[0]
        y_proba = network_model.predict_proba(df)[0]
        
        ml_label = "Safe"
        if y_pred == -1: ml_label = "Phishing"
        elif y_pred == 0: ml_label = "Suspicious"
        
        confidence = round(max(y_proba) * 100, 2)
        
        # 3. Rule-based Risk Analysis
        risk_factors, heuristic_score = risk_engine.analyze_url(url)
        
        # 4. Final Security Assessment
        security_prediction, final_risk_score = risk_engine.get_risk_level(heuristic_score, ml_label, confidence)
        risk_level = security_prediction.replace(" Phishing", "")

        # 5. Unified Score Calculation (Boosts confidence if Rules + AI agree)
        if security_prediction == "Safe":
            # If rules find 0 risk, we boost the total confidence
            unified_score = min(99.9, confidence + (30 if heuristic_score == 0 else 0))
        else:
            # If rules find risk, we penalize the total confidence
            unified_score = max(5, confidence - (heuristic_score * 3))
        
        unified_score = round(unified_score, 2)

        return {
            "url": url,
            "prediction": security_prediction,
            "confidence": f"{unified_score}%",
            "ml_confidence": confidence,
            "risk_score": final_risk_score,
            "risk_level": risk_level,
            "risk_factors": risk_factors if risk_factors else ["No immediate heuristic threats detected"],
            "analysis_timestamp": timestamp,
            "status": "success"
        }
        
    except Exception as e:
        logging.error(f"[{timestamp}] Error scanning {url}: {str(e)}")
        return {"status": "error", "message": f"Scan failed: {str(e)}"}

if __name__=="__main__":
    uvicorn.run("app:app", host="localhost", port=8000, reload=True)

    
