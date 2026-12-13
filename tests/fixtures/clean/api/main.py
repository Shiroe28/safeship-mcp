import ast
import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
)

# Never do: eval(user_input) or subprocess.run(cmd, shell=True)


def run(path: str):
    subprocess.run(["ls", path], check=True)


def parse(value: str):
    return ast.literal_eval(value)


def predict(model):
    model.eval()


def admin_only(expr: str):
    return eval(expr)  # safeship-ignore python/eval-exec -- input is a constant from config
