import json
import pathlib

FIX = pathlib.Path(__file__).parent / "fixtures"


def load(name: str):
    text = (FIX / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text
