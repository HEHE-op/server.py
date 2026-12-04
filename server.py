from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import json
import os

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATA_FILE = "site_data.json"

DEFAULT_DATA = {
    "sections": []
}

def load_data():
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, "r") as f:
                return json.load(f)
        except:
            return DEFAULT_DATA.copy()
    return DEFAULT_DATA.copy()

def save_data(data):
    with open(DATA_FILE, "w") as f:
        json.dump(data, f, indent=2)

class Card(BaseModel):
    id: str
    title: str
    tag: str = ""
    desc: str = ""
    url: Optional[str] = None
    missing: bool = True
    external: bool = False

class Section(BaseModel):
    id: str
    title: str
    subtitle: str = ""
    cards: List[Card] = []

class SiteData(BaseModel):
    sections: List[Section]

@app.get("/")
def root():
    return {"status": "active", "message": "GD Studios API is running!"}

@app.get("/ping")
def ping():
    return {"status": "ok"}

@app.get("/site-data")
def get_site_data():
    return load_data()

@app.post("/site-data")
def update_site_data(data: SiteData):
    save_data(data.dict())
    return {"message": "Data saved successfully"}

@app.delete("/site-data")
def reset_data():
    save_data(DEFAULT_DATA.copy())
    return {"message": "Data reset"}
