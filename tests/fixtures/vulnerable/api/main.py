import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
)


@app.get("/convert")
def convert(name: str):
    subprocess.run(f"convert {name} out.png", shell=True)
    return {"ok": True}


@app.post("/calc")
def calc(expr: str):
    return {"result": eval(expr)}
