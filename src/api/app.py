from fastapi import FastAPI
from pydantic import BaseModel
from src.score.predict import score_url

app = FastAPI(title="URL Reputation Service", version="1.0")

class Req(BaseModel):
    url: str

@app.post("/score")
def score(req: Req):
    return score_url(req.url)
